#include "internal.h"
#include <openssl/core_names.h>
#include <openssl/crypto.h>

// The built-in implementation has process lifetime and no mutable state.
struct evp_mac_st { const char *name; };
static EVP_MAC hmac = {"HMAC"};

struct evp_mac_ctx_st {
    const EVP_MD *digest;
    // These snapshots contain only digest state, never a signing context.
    EVP_MD_CTX inner, outer, active;
};

EVP_MAC *EVP_MAC_fetch(OSSL_LIB_CTX *libctx, const char *algorithm, const char *properties) {
    if (!libctx && (!properties || !*properties) && compat_same_name(algorithm, hmac.name)) return &hmac;
    compat_error(BAD_MAC);
    return NULL;
}

int EVP_MAC_up_ref(EVP_MAC *mac) { return mac == &hmac; }
void EVP_MAC_free(EVP_MAC *mac) { (void)mac; }
int EVP_MAC_is_a(const EVP_MAC *mac, const char *name) { return mac == &hmac && compat_same_name(name, mac->name); }
const char *EVP_MAC_get0_name(const EVP_MAC *mac) { return mac == &hmac ? mac->name : NULL; }
const char *EVP_MAC_get0_description(const EVP_MAC *mac) {
    return mac == &hmac ? "HMAC with SHA-256, SHA-384 or SHA-512" : NULL;
}

int EVP_MAC_names_do_all(const EVP_MAC *mac, void (*fn)(const char *, void *), void *data) {
    if (mac != &hmac || !fn) return compat_error(BAD_MAC);
    fn(mac->name, data);
    return 1;
}

EVP_MAC_CTX *EVP_MAC_CTX_new(EVP_MAC *mac) {
    if (mac != &hmac) {
        compat_error(BAD_MAC);
        return NULL;
    }
    EVP_MAC_CTX *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) compat_error(NO_MEMORY);
    return ctx;
}

void EVP_MAC_CTX_free(EVP_MAC_CTX *ctx) {
    if (ctx) compat_clear(ctx, sizeof(*ctx));
    free(ctx);
}

EVP_MAC_CTX *EVP_MAC_CTX_dup(const EVP_MAC_CTX *src) {
    if (!src) return NULL;
    EVP_MAC_CTX *copy = EVP_MAC_CTX_new(&hmac);
    if (copy) *copy = *src;
    return copy;
}

EVP_MAC *EVP_MAC_CTX_get0_mac(EVP_MAC_CTX *ctx) { return ctx ? &hmac : NULL; }

static const OSSL_PARAM gettable[] = {
    OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, NULL),
    OSSL_PARAM_size_t(OSSL_MAC_PARAM_BLOCK_SIZE, NULL),
    OSSL_PARAM_END
};
static const OSSL_PARAM settable[] = {
    OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_MAC_PARAM_KEY, NULL, 0),
    OSSL_PARAM_END
};

const OSSL_PARAM *EVP_MAC_gettable_ctx_params(const EVP_MAC *mac) { return mac == &hmac ? gettable : NULL; }
const OSSL_PARAM *EVP_MAC_settable_ctx_params(const EVP_MAC *mac) { return mac == &hmac ? settable : NULL; }
const OSSL_PARAM *EVP_MAC_CTX_gettable_params(EVP_MAC_CTX *ctx) { return ctx ? gettable : NULL; }
const OSSL_PARAM *EVP_MAC_CTX_settable_params(EVP_MAC_CTX *ctx) { return ctx ? settable : NULL; }

size_t EVP_MAC_CTX_get_mac_size(EVP_MAC_CTX *ctx) {
    return ctx && ctx->inner.md ? (size_t)EVP_MD_get_size(ctx->inner.md) : 0;
}

size_t EVP_MAC_CTX_get_block_size(EVP_MAC_CTX *ctx) {
    return ctx && ctx->inner.md ? (size_t)EVP_MD_get_block_size(ctx->inner.md) : 0;
}

int EVP_MAC_CTX_get_params(EVP_MAC_CTX *ctx, OSSL_PARAM params[]) {
    if (!ctx) return compat_error(BAD_MAC);
    for (OSSL_PARAM *p = params; p && p->key; ++p) {
        size_t value;
        if (!strcmp(p->key, OSSL_MAC_PARAM_SIZE)) value = EVP_MAC_CTX_get_mac_size(ctx);
        else if (!strcmp(p->key, OSSL_MAC_PARAM_BLOCK_SIZE)) value = EVP_MAC_CTX_get_block_size(ctx);
        else continue;
        if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER) return compat_error(BAD_MAC);
        p->return_size = sizeof(value);
        if (!p->data) continue;
        if (p->data_size == sizeof(unsigned int)) {
            unsigned int small = (unsigned int)value;
            memcpy(p->data, &small, sizeof(small));
            p->return_size = sizeof(small);
        } else if (p->data_size == sizeof(value)) {
            memcpy(p->data, &value, sizeof(value));
        } else return compat_error(BAD_MAC);
    }
    return 1;
}

static const EVP_MD *find_digest(const char *name) {
    if (compat_same_name(name, "SHA256") || compat_same_name(name, "SHA-256") ||
        compat_same_name(name, "SHA2-256")) return EVP_sha256();
    if (compat_same_name(name, "SHA384") || compat_same_name(name, "SHA-384") ||
        compat_same_name(name, "SHA2-384")) return EVP_sha384();
    if (compat_same_name(name, "SHA512") || compat_same_name(name, "SHA-512") ||
        compat_same_name(name, "SHA2-512")) return EVP_sha512();
    return NULL;
}

static int set_key(EVP_MAC_CTX *ctx, const EVP_MD *md, const unsigned char *key, size_t keylen) {
    if (!md || !key || keylen > INT_MAX) return compat_error(BAD_MAC);
    unsigned char block[128] = {0};
    size_t size = (size_t)EVP_MD_get_block_size(md);
    if (keylen > size) {
        if (!EVP_Digest(key, keylen, block, NULL, md, NULL)) {
            compat_clear(block, sizeof(block));
            return 0;
        }
    } else memcpy(block, key, keylen);

    // Retain the two keyed digest prefixes for reinitialization without raw keys.
    compat_clear(ctx, sizeof(*ctx));
    for (size_t i = 0; i < size; ++i) block[i] ^= 0x36;
    int ok = EVP_DigestInit_ex(&ctx->inner, md, NULL) && EVP_DigestUpdate(&ctx->inner, block, size);
    for (size_t i = 0; i < size; ++i) block[i] ^= 0x36 ^ 0x5c;
    ok = ok && EVP_DigestInit_ex(&ctx->outer, md, NULL) && EVP_DigestUpdate(&ctx->outer, block, size);
    compat_clear(block, sizeof(block));
    if (!ok) {
        compat_clear(ctx, sizeof(*ctx));
        return 0;
    }
    ctx->digest = md;
    ctx->active = ctx->inner;
    return 1;
}

static int configure(EVP_MAC_CTX *ctx, const unsigned char *key, size_t keylen, const OSSL_PARAM params[]) {
    if (!ctx || (!key && keylen)) return compat_error(BAD_MAC);
    const EVP_MD *md = ctx->digest;
    for (const OSSL_PARAM *p = params; p && p->key; ++p) {
        if (!strcmp(p->key, OSSL_MAC_PARAM_DIGEST)) {
            char name[32];
            if (p->data_type != OSSL_PARAM_UTF8_STRING || !p->data) return compat_error(BAD_MAC);
            size_t length = p->data_size ? p->data_size : strlen(p->data);
            if (length >= sizeof(name)) return compat_error(BAD_MAC);
            memcpy(name, p->data, length);
            name[length] = 0;
            md = find_digest(name);
            if (!md) return compat_error(BAD_MAC);
        } else if (!strcmp(p->key, OSSL_MAC_PARAM_KEY)) {
            if (p->data_type != OSSL_PARAM_OCTET_STRING || !p->data) return compat_error(BAD_MAC);
            if (!key) {
                key = p->data;
                keylen = p->data_size;
            }
        } else if (!strcmp(p->key, OSSL_MAC_PARAM_PROPERTIES)) {
            if (p->data_type != OSSL_PARAM_UTF8_STRING || !p->data || *(const char *)p->data)
                return compat_error(BAD_MAC);
        } else return compat_error(BAD_MAC);
    }
    if (key) return set_key(ctx, md, key, keylen);
    if (ctx->digest != md) {
        compat_clear(ctx, sizeof(*ctx));
        ctx->digest = md;
    }
    return 1;
}

int EVP_MAC_CTX_set_params(EVP_MAC_CTX *ctx, const OSSL_PARAM params[]) {
    return configure(ctx, NULL, 0, params);
}

int EVP_MAC_init(EVP_MAC_CTX *ctx, const unsigned char *key, size_t keylen, const OSSL_PARAM params[]) {
    if (!configure(ctx, key, keylen, params)) return 0;
    if (!ctx->inner.md) return compat_error(BAD_MAC);
    ctx->active = ctx->inner;
    return 1;
}

int EVP_MAC_update(EVP_MAC_CTX *ctx, const unsigned char *data, size_t datalen) {
    if (!ctx || !ctx->active.md) return compat_error(BAD_MAC);
    return EVP_DigestUpdate(&ctx->active, data, datalen);
}

int EVP_MAC_final(EVP_MAC_CTX *ctx, unsigned char *out, size_t *outl, size_t outsize) {
    if (!ctx || !ctx->active.md) return compat_error(BAD_MAC);
    size_t size = EVP_MAC_CTX_get_mac_size(ctx);
    if (!out) {
        if (!outl) return compat_error(BAD_MAC);
        *outl = size;
        return 1;
    }
    if (outsize < size) return compat_error(BAD_MAC);
    unsigned char digest[EVP_MAX_MD_SIZE];
    EVP_MD_CTX outer = ctx->outer;
    int ok = EVP_DigestFinal_ex(&ctx->active, digest, NULL) &&
             EVP_DigestUpdate(&outer, digest, size) && EVP_DigestFinal_ex(&outer, out, NULL);
    compat_clear(digest, sizeof(digest));
    compat_clear(&outer, sizeof(outer));
    if (outl) *outl = ok ? size : 0;
    return ok;
}

unsigned char *EVP_Q_mac(OSSL_LIB_CTX *libctx, const char *name, const char *propq,
                         const char *subalg, const OSSL_PARAM params[], const void *key, size_t keylen,
                         const unsigned char *data, size_t datalen, unsigned char *out, size_t outsize,
                         size_t *outlen) {
    EVP_MAC *mac = EVP_MAC_fetch(libctx, name, propq);
    if (!mac) return NULL;
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (!ctx) return NULL;
    if (subalg) ctx->digest = find_digest(subalg);
    int ok = (!subalg || ctx->digest) && EVP_MAC_init(ctx, key, keylen, params) && EVP_MAC_update(ctx, data, datalen);
    unsigned char *allocated = NULL;
    if (ok && !out) {
        outsize = EVP_MAC_CTX_get_mac_size(ctx);
        out = allocated = OPENSSL_malloc(outsize);
        if (!out) ok = compat_error(NO_MEMORY);
    }
    if (ok) ok = EVP_MAC_final(ctx, out, outlen, outsize);
    EVP_MAC_CTX_free(ctx);
    if (!ok) {
        OPENSSL_free(allocated);
        return NULL;
    }
    return out;
}
