#include "internal.h"
#include <openssl/core_names.h>
#include <openssl/kdf.h>

struct input {
    unsigned char *data;
    size_t length;
};

struct evp_kdf_ctx_st {
    const EVP_KDF *kdf;
    const EVP_MD *digest;
    struct input key, salt, info, properties;
    uint64_t iterations;
    int mode, pkcs5;
};

int EVP_KDF_is_a(const EVP_KDF *kdf, const char *name) { return kdf && compat_same_name(kdf->name, name); }
const char *EVP_KDF_get0_name(const EVP_KDF *kdf) { return kdf ? kdf->name : NULL; }
const char *EVP_KDF_get0_description(const EVP_KDF *kdf) { return kdf ? kdf->description : NULL; }

int EVP_KDF_names_do_all(const EVP_KDF *kdf, void (*fn)(const char *, void *), void *data) {
    if (!kdf || !fn) return compat_error(BAD_KDF);
    fn(kdf->name, data);
    return 1;
}

const EVP_KDF *EVP_KDF_CTX_kdf(EVP_KDF_CTX *ctx) { return ctx ? ctx->kdf : NULL; }

static void clear_input(struct input *value) {
    if (value->data) {
        compat_clear(value->data, value->length);
        free(value->data);
    }
    *value = (struct input){0};
}

static int copy_input(struct input *dst, const void *src, size_t len) {
    if (len > INT_MAX || (!src && len)) return compat_error(BAD_KDF);
    // Distinguish an explicitly empty password or key from an omitted parameter.
    unsigned char *data = malloc(len ? len : 1);
    if (!data) return compat_error(NO_MEMORY);
    if (len) memcpy(data, src, len);
    clear_input(dst);
    *dst = (struct input){data, len};
    return 1;
}

void EVP_KDF_CTX_reset(EVP_KDF_CTX *ctx) {
    if (!ctx) return;
    const EVP_KDF *kdf = ctx->kdf;
    clear_input(&ctx->key);
    clear_input(&ctx->salt);
    clear_input(&ctx->info);
    clear_input(&ctx->properties);
    *ctx = (EVP_KDF_CTX){.kdf = kdf};
    if (kdf->kind == COMPAT_PBKDF2) {
        ctx->digest = compat_digest_by_name("SHA1");
        ctx->iterations = 2048;
        ctx->pkcs5 = 1;
    }
}

EVP_KDF_CTX *EVP_KDF_CTX_new(EVP_KDF *kdf) {
    if (!EVP_KDF_up_ref(kdf)) {
        compat_error(BAD_KDF);
        return NULL;
    }
    EVP_KDF_CTX *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        EVP_KDF_free(kdf);
        compat_error(NO_MEMORY);
        return NULL;
    }
    ctx->kdf = kdf;
    EVP_KDF_CTX_reset(ctx);
    return ctx;
}

void EVP_KDF_CTX_free(EVP_KDF_CTX *ctx) {
    if (!ctx) return;
    clear_input(&ctx->key);
    clear_input(&ctx->salt);
    clear_input(&ctx->info);
    clear_input(&ctx->properties);
    EVP_KDF_free((EVP_KDF *)ctx->kdf);
    free(ctx);
}

EVP_KDF_CTX *EVP_KDF_CTX_dup(const EVP_KDF_CTX *src) {
    if (!src) return NULL;
    EVP_KDF_CTX *copy = EVP_KDF_CTX_new((EVP_KDF *)src->kdf);
    if (!copy) return NULL;
    copy->digest = src->digest;
    copy->mode = src->mode;
    copy->pkcs5 = src->pkcs5;
    copy->iterations = src->iterations;
    if ((src->key.data && !copy_input(&copy->key, src->key.data, src->key.length)) ||
        (src->salt.data && !copy_input(&copy->salt, src->salt.data, src->salt.length)) ||
        (src->info.data && !copy_input(&copy->info, src->info.data, src->info.length)) ||
        (src->properties.data && !copy_input(&copy->properties, src->properties.data, src->properties.length))) {
        EVP_KDF_CTX_free(copy);
        return NULL;
    }
    return copy;
}

static const OSSL_PARAM hkdf_params[] = {
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_INFO, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_MODE, NULL, 0),
    OSSL_PARAM_int(OSSL_KDF_PARAM_MODE, NULL),
    OSSL_PARAM_END
};
static const OSSL_PARAM pbkdf2_params[] = {
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PASSWORD, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, NULL, 0),
    OSSL_PARAM_uint64(OSSL_KDF_PARAM_ITER, NULL),
    OSSL_PARAM_int(OSSL_KDF_PARAM_PKCS5, NULL),
    OSSL_PARAM_END
};
static const OSSL_PARAM hkdf_gettable[] = {
    OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, NULL),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_INFO, NULL, 0),
    OSSL_PARAM_END
};
static const OSSL_PARAM pbkdf2_gettable[] = {OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, NULL), OSSL_PARAM_END};

const OSSL_PARAM *EVP_KDF_settable_ctx_params(const EVP_KDF *kdf) {
    if (!kdf) return NULL;
    return kdf->kind == COMPAT_HKDF ? hkdf_params : pbkdf2_params;
}

const OSSL_PARAM *EVP_KDF_gettable_ctx_params(const EVP_KDF *kdf) {
    if (!kdf) return NULL;
    return kdf->kind == COMPAT_HKDF ? hkdf_gettable : pbkdf2_gettable;
}

const OSSL_PARAM *EVP_KDF_CTX_settable_params(const EVP_KDF_CTX *ctx) {
    return ctx ? EVP_KDF_settable_ctx_params(ctx->kdf) : NULL;
}

const OSSL_PARAM *EVP_KDF_CTX_gettable_params(const EVP_KDF_CTX *ctx) {
    return ctx ? EVP_KDF_gettable_ctx_params(ctx->kdf) : NULL;
}

size_t EVP_KDF_CTX_get_kdf_size(EVP_KDF_CTX *ctx) {
    if (!ctx) return 0;
    if (ctx->kdf->kind == COMPAT_HKDF && ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY)
        return ctx->digest ? (size_t)EVP_MD_get_size(ctx->digest) : 0;
    return SIZE_MAX;
}

int EVP_KDF_CTX_get_params(EVP_KDF_CTX *ctx, OSSL_PARAM params[]) {
    if (!ctx) return compat_error(BAD_KDF);
    for (OSSL_PARAM *p = params; p && p->key; ++p) {
        if (!strcmp(p->key, OSSL_KDF_PARAM_SIZE)) {
            size_t size = EVP_KDF_CTX_get_kdf_size(ctx);
            if (!size || p->data_type != OSSL_PARAM_UNSIGNED_INTEGER) return compat_error(BAD_KDF);
            p->return_size = sizeof(size);
            if (p->data && p->data_size < sizeof(size)) return compat_error(BAD_KDF);
            if (p->data) memcpy(p->data, &size, sizeof(size));
        } else if (ctx->kdf->kind == COMPAT_HKDF && !strcmp(p->key, OSSL_KDF_PARAM_INFO)) {
            if (p->data_type != OSSL_PARAM_OCTET_STRING) return compat_error(BAD_KDF);
            p->return_size = ctx->info.length;
            if (p->data && p->data_size < ctx->info.length) return compat_error(BAD_KDF);
            if (p->data && ctx->info.length) memcpy(p->data, ctx->info.data, ctx->info.length);
        }
    }
    return 1;
}

static int read_name(const OSSL_PARAM *p, char name[32]) {
    if (p->data_type != OSSL_PARAM_UTF8_STRING || !p->data) return 0;
    size_t n = p->data_size ? p->data_size : strlen(p->data);
    if (n >= 32) return 0;
    memcpy(name, p->data, n);
    name[n] = 0;
    return 1;
}

static int read_mode(const OSSL_PARAM *p, int *mode) {
    if (p->data_type == OSSL_PARAM_INTEGER && p->data_size == sizeof(*mode) && p->data) {
        memcpy(mode, p->data, sizeof(*mode));
        return *mode >= EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND && *mode <= EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    }
    char name[32];
    if (!read_name(p, name)) return 0;
    if (compat_same_name(name, "EXTRACT_AND_EXPAND")) *mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
    else if (compat_same_name(name, "EXTRACT_ONLY")) *mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
    else if (compat_same_name(name, "EXPAND_ONLY")) *mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    else return 0;
    return 1;
}

static int read_iterations(const OSSL_PARAM *p, uint64_t *iterations) {
    if (!p->data || p->data_type != OSSL_PARAM_UNSIGNED_INTEGER) return 0;
    if (p->data_size == sizeof(unsigned int)) {
        unsigned int value;
        memcpy(&value, p->data, sizeof(value));
        *iterations = value;
    } else if (p->data_size == sizeof(*iterations)) {
        memcpy(iterations, p->data, sizeof(*iterations));
    } else return 0;
    return *iterations != 0;
}

static int read_info(struct input *info, const OSSL_PARAM *params) {
    size_t size = 0;
    for (const OSSL_PARAM *p = params; p->key; ++p) {
        if (strcmp(p->key, OSSL_KDF_PARAM_INFO)) continue;
        if (p->data_type != OSSL_PARAM_OCTET_STRING || (!p->data && p->data_size) ||
            p->data_size > 32768 - size) return compat_error(BAD_KDF);
        size += p->data_size;
    }
    info->data = malloc(size ? size : 1);
    if (!info->data) return compat_error(NO_MEMORY);
    for (const OSSL_PARAM *p = params; p->key; ++p) {
        if (strcmp(p->key, OSSL_KDF_PARAM_INFO) || !p->data_size) continue;
        memcpy(info->data + info->length, p->data, p->data_size);
        info->length += p->data_size;
    }
    return 1;
}

static void replace_input(struct input *dst, struct input *value) {
    if (!value->data) return;
    clear_input(dst);
    *dst = *value;
}

int EVP_KDF_CTX_set_params(EVP_KDF_CTX *ctx, const OSSL_PARAM params[]) {
    if (!ctx) return compat_error(BAD_KDF);
    int is_hkdf = ctx->kdf->kind == COMPAT_HKDF;
    const EVP_MD *md = ctx->digest;
    int mode = ctx->mode, pkcs5 = ctx->pkcs5;
    uint64_t iterations = ctx->iterations;
    struct input key = {0}, salt = {0}, info = {0};
    const OSSL_PARAM *properties = NULL;
    int digest_requested = 0;
    for (const OSSL_PARAM *p = params; p && p->key; ++p) {
        if (!strcmp(p->key, OSSL_KDF_PARAM_DIGEST)) {
            char name[32];
            digest_requested = 1;
            if (!read_name(p, name) || !(md = compat_digest_by_name(name)) || EVP_MD_xof(md)) goto invalid;
        } else if (!strcmp(p->key, OSSL_KDF_PARAM_PROPERTIES)) {
            properties = p;
        } else if (!strcmp(p->key, is_hkdf ? OSSL_KDF_PARAM_KEY : OSSL_KDF_PARAM_PASSWORD) ||
                   !strcmp(p->key, OSSL_KDF_PARAM_SALT)) {
            struct input *dst = !strcmp(p->key, OSSL_KDF_PARAM_SALT) ? &salt : &key;
            if (p->data_type != OSSL_PARAM_OCTET_STRING || !copy_input(dst, p->data, p->data_size)) goto invalid;
        } else if (is_hkdf && !strcmp(p->key, OSSL_KDF_PARAM_MODE)) {
            if (!read_mode(p, &mode)) goto invalid;
        } else if (is_hkdf && !strcmp(p->key, OSSL_KDF_PARAM_INFO)) {
            if (!info.data && !read_info(&info, params)) goto invalid;
        } else if (!is_hkdf && !strcmp(p->key, OSSL_KDF_PARAM_ITER)) {
            if (!read_iterations(p, &iterations)) goto invalid;
        } else if (!is_hkdf && !strcmp(p->key, OSSL_KDF_PARAM_PKCS5)) {
            if (p->data_type != OSSL_PARAM_INTEGER || !p->data || p->data_size != sizeof(pkcs5)) goto invalid;
            memcpy(&pkcs5, p->data, sizeof(pkcs5));
        } else goto invalid;
    }
    if (!is_hkdf && !pkcs5 && (iterations < 1000 || (salt.data && salt.length < 16))) goto invalid;
    if (properties || digest_requested) {
        char *query = properties ? compat_property_param(properties) : NULL;
        if ((properties && !query) || !compat_properties_match(ctx->kdf->owner, query)) {
            free(query);
            goto invalid;
        }
        clear_input(&ctx->properties);
        if (query) ctx->properties = (struct input){(unsigned char *)query, strlen(query) + 1};
    }
    replace_input(&ctx->key, &key);
    replace_input(&ctx->salt, &salt);
    replace_input(&ctx->info, &info);
    ctx->digest = md;
    ctx->mode = mode;
    ctx->iterations = iterations;
    ctx->pkcs5 = pkcs5;
    return 1;

invalid:
    clear_input(&key);
    clear_input(&salt);
    clear_input(&info);
    return compat_error(BAD_KDF);
}

static int derive_hkdf(const EVP_KDF_CTX *ctx, EVP_MAC_CTX *mac, unsigned char *out, size_t length) {
    size_t size = (size_t)EVP_MD_get_size(ctx->digest);
    if (!length || length > 255 * size ||
        (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY && length != size)) return compat_error(BAD_KDF);

    unsigned char prk[EVP_MAX_MD_SIZE] = {0}, block[EVP_MAX_MD_SIZE];
    const unsigned char *key = ctx->key.data;
    size_t keylen = ctx->key.length;
    int ok = 1;
    if (ctx->mode != EVP_KDF_HKDF_MODE_EXPAND_ONLY) {
        const unsigned char *salt = ctx->salt.data ? ctx->salt.data : prk;
        size_t saltlen = ctx->salt.data ? ctx->salt.length : size;
        ok = compat_hmac_set_key(mac, ctx->digest, salt, saltlen) &&
             EVP_MAC_update(mac, key, keylen) && EVP_MAC_final(mac, prk, NULL, sizeof(prk));
        if (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY) {
            if (ok) memcpy(out, prk, size);
            compat_clear(prk, sizeof(prk));
            return ok;
        }
        key = prk;
        keylen = size;
    }
    ok = ok && compat_hmac_set_key(mac, ctx->digest, key, keylen);
    for (size_t offset = 0; ok && offset < length; offset += size) {
        unsigned char counter = (unsigned char)(1 + offset / size);
        ok = EVP_MAC_init(mac, NULL, 0, NULL) &&
             (!offset || EVP_MAC_update(mac, block, size)) &&
             EVP_MAC_update(mac, ctx->info.data, ctx->info.length) &&
             EVP_MAC_update(mac, &counter, 1) && EVP_MAC_final(mac, block, NULL, sizeof(block));
        if (ok) memcpy(out + offset, block, length - offset < size ? length - offset : size);
    }
    compat_clear(prk, sizeof(prk));
    compat_clear(block, sizeof(block));
    return ok;
}

static int derive_pbkdf2(const EVP_KDF_CTX *ctx, EVP_MAC_CTX *mac, unsigned char *out, size_t length) {
    size_t size = (size_t)EVP_MD_get_size(ctx->digest);
    if (!ctx->salt.data || length > INT_MAX ||
        (!ctx->pkcs5 && (ctx->salt.length < 16 || ctx->iterations < 1000 || length < 14)))
        return compat_error(BAD_KDF);

    unsigned char u[EVP_MAX_MD_SIZE], block[EVP_MAX_MD_SIZE];
    int ok = compat_hmac_set_key(mac, ctx->digest, ctx->key.data, ctx->key.length);
    for (size_t offset = 0; ok && offset < length; offset += size) {
        uint32_t index = (uint32_t)(1 + offset / size);
        unsigned char counter[] = {
            (unsigned char)(index >> 24), (unsigned char)(index >> 16),
            (unsigned char)(index >> 8), (unsigned char)index
        };
        ok = EVP_MAC_init(mac, NULL, 0, NULL) && EVP_MAC_update(mac, ctx->salt.data, ctx->salt.length) &&
             EVP_MAC_update(mac, counter, sizeof(counter)) && EVP_MAC_final(mac, u, NULL, sizeof(u));
        if (!ok) break;
        memcpy(block, u, size);
        for (uint64_t round = 1; round < ctx->iterations; ++round) {
            ok = EVP_MAC_init(mac, NULL, 0, NULL) && EVP_MAC_update(mac, u, size) &&
                 EVP_MAC_final(mac, u, NULL, sizeof(u));
            if (!ok) break;
            for (size_t i = 0; i < size; ++i) block[i] ^= u[i];
        }
        if (ok) memcpy(out + offset, block, length - offset < size ? length - offset : size);
    }
    compat_clear(u, sizeof(u));
    compat_clear(block, sizeof(block));
    return ok;
}

int EVP_KDF_derive(EVP_KDF_CTX *ctx, unsigned char *key, size_t keylen, const OSSL_PARAM params[]) {
    if (!ctx || !key) return compat_error(BAD_KDF);
    if (!EVP_KDF_CTX_set_params(ctx, params)) return 0;
    if (!ctx->digest || !ctx->key.data) return compat_error(BAD_KDF);
    EVP_MAC *hmac = EVP_MAC_fetch(ctx->kdf->owner, "HMAC", (const char *)ctx->properties.data);
    EVP_MAC_CTX *mac = EVP_MAC_CTX_new(hmac);
    EVP_MAC_free(hmac);
    if (!mac) return 0;
    int ok = ctx->kdf->kind == COMPAT_HKDF ? derive_hkdf(ctx, mac, key, keylen) : derive_pbkdf2(ctx, mac, key, keylen);
    EVP_MAC_CTX_free(mac);
    return ok;
}
