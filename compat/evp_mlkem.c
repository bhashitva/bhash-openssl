#include "internal.h"
#include <openssl/core_names.h>

struct mlkem {
    const char *name;
    int id, rank;
    size_t public_size, private_size, ciphertext_size;
};

static const struct mlkem variants[] = {
    {"ML-KEM-512", EVP_PKEY_ML_KEM_512, 2, 800, 1632, 768},
    {"ML-KEM-768", EVP_PKEY_ML_KEM_768, 3, 1184, 2400, 1088},
    {"ML-KEM-1024", EVP_PKEY_ML_KEM_1024, 4, 1568, 3168, 1568}
};

enum operation { NONE, KEYGEN, IMPORT, ENCAPSULATE, DECAPSULATE };
struct evp_pkey_ctx_st {
    const struct mlkem *variant;
    EVP_PKEY *key;
    enum operation operation;
    unsigned char seed[64];
    int seeded;
};

OSSL_PARAM OSSL_PARAM_construct_octet_string(const char *key, void *data, size_t length) {
    return (OSSL_PARAM)OSSL_PARAM_octet_string(key, data, length);
}

OSSL_PARAM OSSL_PARAM_construct_end(void) {
    return (OSSL_PARAM)OSSL_PARAM_END;
}

static const struct mlkem *by_id(int id) {
    for (size_t i = 0; i < sizeof(variants)/sizeof(variants[0]); i++)
        if (variants[i].id == id) return &variants[i];
    return NULL;
}

static int same_name(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        char c = *a++;
        if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
        if (c != *b++) return 0;
    }
    return *a == *b;
}

const char *EVP_PKEY_get0_type_name(const EVP_PKEY *key) {
    if (!key) return NULL;
    const struct mlkem *v = by_id(key->type);
    if (v) return v->name;
    switch (key->type) {
        case EVP_PKEY_RSA: return "RSA";
        case EVP_PKEY_EC: return "EC";
        case EVP_PKEY_ED25519: return "ED25519";
        case EVP_PKEY_ML_DSA_44: return "ML-DSA-44";
        case EVP_PKEY_ML_DSA_65: return "ML-DSA-65";
        case EVP_PKEY_ML_DSA_87: return "ML-DSA-87";
        default: return NULL;
    }
}

int EVP_PKEY_is_a(const EVP_PKEY *key, const char *name) {
    return same_name(name, EVP_PKEY_get0_type_name(key));
}

int EVP_PKEY_get_size(const EVP_PKEY *key) {
    const struct mlkem *v = key ? by_id(key->type) : NULL;
    if (!v) return 0;
    return (int)v->ciphertext_size;
}

static EVP_PKEY_CTX *new_context(const struct mlkem *v, EVP_PKEY *key) {
    if (!v) {
        compat_error(BAD_KEY);
        return NULL;
    }
    EVP_PKEY_CTX *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    ctx->variant = v;
    if (key) EVP_PKEY_up_ref(key);
    ctx->key = key;
    return ctx;
}

EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_name(OSSL_LIB_CTX *libctx, const char *name, const char *propq) {
    if (!libctx && (!propq || !*propq)) {
        for (size_t i = 0; i < sizeof(variants)/sizeof(variants[0]); i++)
            if (same_name(name, variants[i].name)) return new_context(&variants[i], NULL);
    }
    compat_error(BAD_ARGUMENT);
    return NULL;
}

EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX *libctx, EVP_PKEY *key, const char *propq) {
    if (libctx || !key || (propq && *propq)) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    return new_context(by_id(key->type), key);
}

EVP_PKEY_CTX *EVP_PKEY_CTX_new(EVP_PKEY *key, ENGINE *engine) {
    if (engine) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    return EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
}

EVP_PKEY_CTX *EVP_PKEY_CTX_new_id(int id, ENGINE *engine) {
    if (engine) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    return new_context(by_id(id), NULL);
}

void EVP_PKEY_CTX_free(EVP_PKEY_CTX *ctx) {
    if (!ctx) return;
    EVP_PKEY_free(ctx->key);
    compat_clear(ctx, sizeof(*ctx));
    free(ctx);
}

static int init(EVP_PKEY_CTX *ctx, enum operation op) {
    if (!ctx) return compat_error(BAD_ARGUMENT);
    compat_clear(ctx->seed, sizeof(ctx->seed));
    ctx->seeded = 0;
    ctx->operation = op;
    return 1;
}

int EVP_PKEY_keygen_init(EVP_PKEY_CTX *ctx) { return init(ctx, KEYGEN); }
int EVP_PKEY_fromdata_init(EVP_PKEY_CTX *ctx) { return init(ctx, IMPORT); }

int EVP_PKEY_CTX_set_params(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]) {
    if (!ctx || !params) return compat_error(BAD_ARGUMENT);
    if (!params->key) return 1;
    if (ctx->operation != KEYGEN || strcmp(params->key, OSSL_PKEY_PARAM_ML_KEM_SEED) ||
        params->data_type != OSSL_PARAM_OCTET_STRING || !params->data ||
        params->data_size != sizeof(ctx->seed) || params[1].key)
        return compat_error(BAD_ARGUMENT);
    memcpy(ctx->seed, params->data, sizeof(ctx->seed));
    ctx->seeded = 1;
    return 1;
}

// A public-only object contains ek. A private object contains dk, which
// embeds ek, followed by the optional seed. EVP_PKEY_free wipes the payload.
static EVP_PKEY *allocate_key(const struct mlkem *v, size_t length) {
    EVP_PKEY *key = calloc(1, sizeof(*key) + length);
    if (!key) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    atomic_init(&key->refs, 1);
    key->type = v->id;
    key->length = length;
    return key;
}

static const unsigned char *public_key(const struct mlkem *v, const EVP_PKEY *key) {
    return key->der + (key->length == v->public_size ? 0 : 384*v->rank);
}

static EVP_PKEY *generate(const struct mlkem *v, const unsigned char *seed) {
    EVP_PKEY *key = allocate_key(v, v->private_size + 64);
    if (!key) return NULL;
    unsigned char *stored = key->der + v->private_size;
    if (seed) memcpy(stored, seed, 64);
    if (!bhash_compat_mlkem_generate(v->rank, (uintptr_t)stored, (uintptr_t)key->der, !seed)) {
        EVP_PKEY_free(key);
        compat_error(BAD_KEY);
        return NULL;
    }
    return key;
}

int EVP_PKEY_generate(EVP_PKEY_CTX *ctx, EVP_PKEY **key) {
    if (!ctx || !key || ctx->operation != KEYGEN) return compat_error(BAD_ARGUMENT);
    EVP_PKEY *next = generate(ctx->variant, ctx->seeded ? ctx->seed : NULL);
    if (!next) return 0;
    EVP_PKEY_free(*key);
    *key = next;
    return 1;
}

int EVP_PKEY_keygen(EVP_PKEY_CTX *ctx, EVP_PKEY **key) { return EVP_PKEY_generate(ctx, key); }

EVP_PKEY *EVP_PKEY_Q_keygen(OSSL_LIB_CTX *libctx, const char *propq, const char *type, ...) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, type, propq);
    EVP_PKEY *key = NULL;
    if (ctx && EVP_PKEY_keygen_init(ctx)) EVP_PKEY_generate(ctx, &key);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

int EVP_PKEY_fromdata(EVP_PKEY_CTX *ctx, EVP_PKEY **key, int selection, OSSL_PARAM params[]) {
    if (!ctx || !key || !params || ctx->operation != IMPORT ||
        (selection != EVP_PKEY_PUBLIC_KEY && selection != EVP_PKEY_PRIVATE_KEY && selection != EVP_PKEY_KEYPAIR))
        return compat_error(BAD_ARGUMENT);
    const struct mlkem *v = ctx->variant;
    const unsigned char *pub = NULL, *priv = NULL, *seed = NULL;
    for (const OSSL_PARAM *p = params; p->key; p++) {
        if (p->data_type != OSSL_PARAM_OCTET_STRING || !p->data) return compat_error(BAD_KEY);
        if (!strcmp(p->key, OSSL_PKEY_PARAM_PUB_KEY) || !strcmp(p->key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) {
            if (pub || p->data_size != v->public_size) return compat_error(BAD_KEY);
            pub = p->data;
        } else if (!strcmp(p->key, OSSL_PKEY_PARAM_PRIV_KEY)) {
            if (priv || p->data_size != v->private_size) return compat_error(BAD_KEY);
            priv = p->data;
        } else if (!strcmp(p->key, OSSL_PKEY_PARAM_ML_KEM_SEED)) {
            if (seed || p->data_size != 64) return compat_error(BAD_KEY);
            seed = p->data;
        } else return compat_error(BAD_ARGUMENT);
    }
    int public_only = selection == EVP_PKEY_PUBLIC_KEY;
    if (public_only ? (!pub || priv || seed) : (!priv && !seed)) return compat_error(BAD_KEY);
    EVP_PKEY *next;
    if (seed) {
        next = generate(v, seed);
    } else {
        const unsigned char *encoded = public_only ? pub : priv;
        if (!bhash_compat_mlkem_validate(v->rank, (uintptr_t)encoded, !public_only))
            return compat_error(BAD_KEY);
        next = allocate_key(v, public_only ? v->public_size : v->private_size);
        if (next) memcpy(next->der, encoded, next->length);
    }
    if (!next) return 0;
    if (pub && memcmp(pub, public_key(v, next), v->public_size)) {
        EVP_PKEY_free(next);
        return compat_error(BAD_KEY);
    }
    EVP_PKEY_free(*key);
    *key = next;
    return 1;
}

int EVP_PKEY_get_octet_string_param(const EVP_PKEY *key, const char *name,
                                    unsigned char *buf, size_t capacity, size_t *length) {
    const struct mlkem *v = key ? by_id(key->type) : NULL;
    if (!v || !name || (!buf && !length)) return compat_error(BAD_ARGUMENT);
    const unsigned char *value;
    size_t size;
    if (!strcmp(name, OSSL_PKEY_PARAM_PUB_KEY) || !strcmp(name, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) {
        value = public_key(v, key);
        size = v->public_size;
    } else if (!strcmp(name, OSSL_PKEY_PARAM_PRIV_KEY) && key->length >= v->private_size) {
        value = key->der;
        size = v->private_size;
    } else if (!strcmp(name, OSSL_PKEY_PARAM_ML_KEM_SEED) && key->length == v->private_size + 64) {
        value = key->der + v->private_size;
        size = 64;
    } else return compat_error(BAD_KEY);
    if (length) *length = size;
    if (!buf) return 1;
    if (capacity < size) return compat_error(BAD_ARGUMENT);
    memcpy(buf, value, size);
    return 1;
}

int EVP_PKEY_encapsulate_init(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]) {
    if (!ctx || !ctx->key || (params && params->key)) return compat_error(BAD_ARGUMENT);
    return init(ctx, ENCAPSULATE);
}

int EVP_PKEY_decapsulate_init(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]) {
    if (!ctx || !ctx->key || ctx->key->length < ctx->variant->private_size || (params && params->key))
        return compat_error(BAD_ARGUMENT);
    return init(ctx, DECAPSULATE);
}

int EVP_PKEY_encapsulate(EVP_PKEY_CTX *ctx, unsigned char *wrapped, size_t *wrappedlen,
                         unsigned char *secret, size_t *secretlen) {
    if (!ctx || ctx->operation != ENCAPSULATE) return compat_error(BAD_ARGUMENT);
    const struct mlkem *v = ctx->variant;
    if (!wrapped) {
        if (wrappedlen) *wrappedlen = v->ciphertext_size;
        if (secretlen) *secretlen = 32;
        return 1;
    }
    if (!wrappedlen || !secretlen || !secret || *wrappedlen < v->ciphertext_size || *secretlen < 32)
        return compat_error(BAD_ARGUMENT);
    if (!bhash_compat_mlkem_encapsulate(v->rank, (uintptr_t)public_key(v, ctx->key),
                                        (uintptr_t)wrapped, (uintptr_t)secret))
        return compat_error(BAD_KEY);
    *wrappedlen = v->ciphertext_size;
    *secretlen = 32;
    return 1;
}

int EVP_PKEY_decapsulate(EVP_PKEY_CTX *ctx, unsigned char *secret, size_t *secretlen,
                         const unsigned char *wrapped, size_t wrappedlen) {
    if (!ctx || ctx->operation != DECAPSULATE || !secretlen || !wrapped ||
        wrappedlen != ctx->variant->ciphertext_size) return compat_error(BAD_ARGUMENT);
    if (secret) {
        if (*secretlen < 32) return compat_error(BAD_ARGUMENT);
        if (!bhash_compat_mlkem_decapsulate(ctx->variant->rank, (uintptr_t)ctx->key->der,
                                            (uintptr_t)wrapped, (uintptr_t)secret))
            return compat_error(BAD_KEY);
    }
    *secretlen = 32;
    return 1;
}
