#include "internal.h"
#include <openssl/core_names.h>

enum family { ML_KEM, ML_DSA, SLH_DSA };

struct variant {
    const char *name;
    int id, profile;
    size_t public_size, private_size, output_size;
    size_t seed_size, public_offset;
    enum family family;
    unsigned char tls_oid;
};

static const struct variant variants[] = {
    {"ML-KEM-512", EVP_PKEY_ML_KEM_512, 2, 800, 1632, 768, 64, 768, ML_KEM, 0},
    {"ML-KEM-768", EVP_PKEY_ML_KEM_768, 3, 1184, 2400, 1088, 64, 1152, ML_KEM, 0},
    {"ML-KEM-1024", EVP_PKEY_ML_KEM_1024, 4, 1568, 3168, 1568, 64, 1536, ML_KEM, 0},
    {"ML-DSA-44", EVP_PKEY_ML_DSA_44, 5, 1312, 2560, 2420, 32, 2560, ML_DSA, 17},
    {"ML-DSA-65", EVP_PKEY_ML_DSA_65, 4, 1952, 4032, 3309, 32, 4032, ML_DSA, 18},
    {"ML-DSA-87", EVP_PKEY_ML_DSA_87, 6, 2592, 4896, 4627, 32, 4896, ML_DSA, 19},
    {"SLH-DSA-SHA2-128s", EVP_PKEY_SLH_DSA_SHA2_128S, 0, 32, 64, 7856, 48, 32, SLH_DSA, 0},
    {"SLH-DSA-SHA2-128f", EVP_PKEY_SLH_DSA_SHA2_128F, 1, 32, 64, 17088, 48, 32, SLH_DSA, 0},
    {"SLH-DSA-SHA2-192s", EVP_PKEY_SLH_DSA_SHA2_192S, 2, 48, 96, 16224, 72, 48, SLH_DSA, 0},
    {"SLH-DSA-SHA2-192f", EVP_PKEY_SLH_DSA_SHA2_192F, 3, 48, 96, 35664, 72, 48, SLH_DSA, 0},
    {"SLH-DSA-SHA2-256s", EVP_PKEY_SLH_DSA_SHA2_256S, 4, 64, 128, 29792, 96, 64, SLH_DSA, 0},
    {"SLH-DSA-SHA2-256f", EVP_PKEY_SLH_DSA_SHA2_256F, 5, 64, 128, 49856, 96, 64, SLH_DSA, 0},
    {"SLH-DSA-SHAKE-128s", EVP_PKEY_SLH_DSA_SHAKE_128S, 6, 32, 64, 7856, 48, 32, SLH_DSA, 0},
    {"SLH-DSA-SHAKE-128f", EVP_PKEY_SLH_DSA_SHAKE_128F, 7, 32, 64, 17088, 48, 32, SLH_DSA, 0},
    {"SLH-DSA-SHAKE-192s", EVP_PKEY_SLH_DSA_SHAKE_192S, 8, 48, 96, 16224, 72, 48, SLH_DSA, 0},
    {"SLH-DSA-SHAKE-192f", EVP_PKEY_SLH_DSA_SHAKE_192F, 9, 48, 96, 35664, 72, 48, SLH_DSA, 0},
    {"SLH-DSA-SHAKE-256s", EVP_PKEY_SLH_DSA_SHAKE_256S, 10, 64, 128, 29792, 96, 64, SLH_DSA, 0},
    {"SLH-DSA-SHAKE-256f", EVP_PKEY_SLH_DSA_SHAKE_256F, 11, 64, 128, 49856, 96, 64, SLH_DSA, 0}
};

enum operation { NONE, KEYGEN, IMPORT, ENCAPSULATE, DECAPSULATE, SIGN, VERIFY };
struct evp_pkey_ctx_st {
    const struct variant *variant;
    EVP_PKEY *key;
    enum operation operation;
    unsigned char seed[96];
    int seeded;
    // Length, up to 255 context bytes, signing flag and deterministic flag.
    unsigned char context[258];
};

OSSL_PARAM OSSL_PARAM_construct_utf8_string(const char *key, char *data, size_t length) {
    if (!length && data) length = strlen(data);
    return (OSSL_PARAM)OSSL_PARAM_utf8_string(key, data, length);
}

OSSL_PARAM OSSL_PARAM_construct_size_t(const char *key, size_t *data) {
    return (OSSL_PARAM)OSSL_PARAM_size_t(key, data);
}

OSSL_PARAM OSSL_PARAM_construct_uint64(const char *key, uint64_t *data) {
    return (OSSL_PARAM)OSSL_PARAM_uint64(key, data);
}

OSSL_PARAM OSSL_PARAM_construct_uint(const char *key, unsigned int *data) {
    return (OSSL_PARAM)OSSL_PARAM_uint(key, data);
}

OSSL_PARAM OSSL_PARAM_construct_octet_string(const char *key, void *data, size_t length) {
    return (OSSL_PARAM)OSSL_PARAM_octet_string(key, data, length);
}

OSSL_PARAM OSSL_PARAM_construct_int(const char *key, int *data) {
    return (OSSL_PARAM)OSSL_PARAM_int(key, data);
}

OSSL_PARAM OSSL_PARAM_construct_end(void) {
    return (OSSL_PARAM)OSSL_PARAM_END;
}

static const struct variant *by_id(int id) {
    for (size_t i = 0; i < sizeof(variants)/sizeof(variants[0]); i++)
        if (variants[i].id == id) return &variants[i];
    return NULL;
}

const char *EVP_PKEY_get0_type_name(const EVP_PKEY *key) {
    if (!key) return NULL;
    const struct variant *v = by_id(key->type);
    if (v) return v->name;
    switch (key->type) {
        case EVP_PKEY_RSA: return "RSA";
        case EVP_PKEY_EC: return "EC";
        case EVP_PKEY_ED25519: return "ED25519";
        default: return NULL;
    }
}

int EVP_PKEY_is_a(const EVP_PKEY *key, const char *name) {
    return compat_same_name(name, EVP_PKEY_get0_type_name(key));
}

int EVP_PKEY_get_size(const EVP_PKEY *key) {
    const struct variant *v = key ? by_id(key->type) : NULL;
    if (!v) return 0;
    return (int)v->output_size;
}

static EVP_PKEY_CTX *new_context(const struct variant *v, EVP_PKEY *key) {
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
            if (compat_same_name(name, variants[i].name)) return new_context(&variants[i], NULL);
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
    memset(ctx->context, 0, sizeof(ctx->context));
    ctx->operation = op;
    return 1;
}

int EVP_PKEY_keygen_init(EVP_PKEY_CTX *ctx) { return init(ctx, KEYGEN); }
int EVP_PKEY_fromdata_init(EVP_PKEY_CTX *ctx) { return init(ctx, IMPORT); }

static int signature_params(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]) {
    const OSSL_PARAM *context = NULL;
    int deterministic = ctx->context[257];
    for (const OSSL_PARAM *p = params; p->key; p++) {
        if (!strcmp(p->key, OSSL_SIGNATURE_PARAM_CONTEXT_STRING)) {
            if (context || p->data_type != OSSL_PARAM_OCTET_STRING || p->data_size > 255 ||
                (!p->data && p->data_size)) return compat_error(BAD_ARGUMENT);
            context = p;
        } else if (ctx->variant->family == SLH_DSA && ctx->operation == SIGN &&
                   !strcmp(p->key, OSSL_SIGNATURE_PARAM_DETERMINISTIC)) {
            if (p->data_type != OSSL_PARAM_INTEGER || !p->data || p->data_size != sizeof(int))
                return compat_error(BAD_ARGUMENT);
            memcpy(&deterministic, p->data, sizeof(deterministic));
            if (deterministic != 0 && deterministic != 1) return compat_error(BAD_ARGUMENT);
        } else return compat_error(BAD_ARGUMENT);
    }
    if (context) {
        ctx->context[0] = (unsigned char)context->data_size;
        if (context->data_size) memcpy(ctx->context + 1, context->data, context->data_size);
    }
    ctx->context[257] = (unsigned char)deterministic;
    return 1;
}

int EVP_PKEY_CTX_set_params(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]) {
    if (!ctx || !params) return compat_error(BAD_ARGUMENT);
    if (!params->key) return 1;
    if (ctx->operation == SIGN || ctx->operation == VERIFY) return signature_params(ctx, params);
    if (ctx->operation != KEYGEN || strcmp(params->key, OSSL_PKEY_PARAM_ML_DSA_SEED) ||
        params->data_type != OSSL_PARAM_OCTET_STRING || !params->data ||
        params->data_size != ctx->variant->seed_size || params[1].key)
        return compat_error(BAD_ARGUMENT);
    memcpy(ctx->seed, params->data, params->data_size);
    ctx->seeded = 1;
    return 1;
}

// A private object stores the expanded key and, for ML-DSA, its public key.
// ML-KEM and SLH-DSA embed the public key in the private key.
static size_t seed_offset(const struct variant *v) {
    return v->private_size + (v->family == ML_DSA ? v->public_size : 0);
}

static EVP_PKEY *allocate_key(const struct variant *v, size_t length) {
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

static const unsigned char *public_key(const struct variant *v, const EVP_PKEY *key) {
    return key->data + (key->length == v->public_size ? 0 : v->public_offset);
}

static EVP_PKEY *generate(const struct variant *v, const unsigned char *seed) {
    if (v->family == SLH_DSA) {
        EVP_PKEY *key = allocate_key(v, v->private_size);
        if (!key) return NULL;
        if (seed) memcpy(key->data, seed, v->seed_size);
        if (bhash_compat_slh_dsa_key(v->profile, (uintptr_t)key->data, !seed)) return key;
        EVP_PKEY_free(key);
        compat_error(BAD_KEY);
        return NULL;
    }
    // RFC 9881 seed-only PrivateKeyInfo for the existing TLS identity loader.
    static const unsigned char prefix[] = {
        0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
        0x01, 0x65, 0x03, 0x04, 0x03, 0x00, 0x04, 0x22, 0x80, 0x20
    };
    size_t length = seed_offset(v) + v->seed_size;
    size_t der_length = v->tls_oid ? sizeof(prefix) + v->seed_size : 0;
    EVP_PKEY *key = allocate_key(v, length + der_length);
    if (!key) return NULL;
    key->length = length;
    unsigned char *stored = key->data + seed_offset(v);
    if (seed) memcpy(stored, seed, v->seed_size);
    int ok;
    if (v->tls_oid) {
        ok = (int)bhash_compat_mldsa_generate(v->profile, (uintptr_t)stored, (uintptr_t)key->data,
                                            (uintptr_t)(key->data + v->public_offset), !seed);
        key->der = key->data + length;
        key->der_length = der_length;
        memcpy(key->der, prefix, sizeof(prefix));
        key->der[17] = v->tls_oid;
        memcpy(key->der + sizeof(prefix), stored, v->seed_size);
    } else {
        ok = (int)bhash_compat_mlkem_generate(v->profile, (uintptr_t)stored, (uintptr_t)key->data, !seed);
    }
    if (!ok) {
        EVP_PKEY_free(key);
        compat_error(BAD_KEY);
        return NULL;
    }
    return key;
}

EVP_PKEY *compat_mldsa_key(int type, const unsigned char *seed) {
    if (!seed) {
        compat_error(BAD_KEY);
        return NULL;
    }
    return generate(by_id(type), seed);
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
    const struct variant *v = ctx->variant;
    const unsigned char *pub = NULL, *priv = NULL, *seed = NULL;
    for (const OSSL_PARAM *p = params; p->key; p++) {
        if (p->data_type != OSSL_PARAM_OCTET_STRING || !p->data) return compat_error(BAD_KEY);
        if (!strcmp(p->key, OSSL_PKEY_PARAM_PUB_KEY) || !strcmp(p->key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) {
            if (pub || p->data_size != v->public_size) return compat_error(BAD_KEY);
            pub = p->data;
        } else if (!strcmp(p->key, OSSL_PKEY_PARAM_PRIV_KEY)) {
            if (priv || p->data_size != v->private_size) return compat_error(BAD_KEY);
            priv = p->data;
        } else if (!strcmp(p->key, OSSL_PKEY_PARAM_ML_DSA_SEED)) {
            if (v->family == SLH_DSA || seed || p->data_size != v->seed_size) return compat_error(BAD_KEY);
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
        if (v->family == ML_KEM && !bhash_compat_mlkem_validate(v->profile, (uintptr_t)encoded, !public_only))
            return compat_error(BAD_KEY);
        next = allocate_key(v, public_only ? v->public_size : seed_offset(v));
        if (!next) return 0;
        memcpy(next->data, encoded, public_only ? v->public_size : v->private_size);
        if (v->family == SLH_DSA && !public_only && !bhash_compat_slh_dsa_key(v->profile, (uintptr_t)next->data, 2)) {
            EVP_PKEY_free(next);
            return compat_error(BAD_KEY);
        }
        if (v->family == ML_DSA && !public_only &&
            !bhash_compat_mldsa_import(v->profile, (uintptr_t)next->data, (uintptr_t)(next->data + v->public_offset))) {
            EVP_PKEY_free(next);
            return compat_error(BAD_KEY);
        }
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
    const struct variant *v = key ? by_id(key->type) : NULL;
    if (!v || !name || (!buf && !length)) return compat_error(BAD_ARGUMENT);
    const unsigned char *value;
    size_t size;
    if (!strcmp(name, OSSL_PKEY_PARAM_PUB_KEY) || !strcmp(name, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) {
        value = public_key(v, key);
        size = v->public_size;
    } else if (!strcmp(name, OSSL_PKEY_PARAM_PRIV_KEY) && key->length >= v->private_size) {
        value = key->data;
        size = v->private_size;
    } else if (v->family != SLH_DSA && !strcmp(name, OSSL_PKEY_PARAM_ML_DSA_SEED) && key->length == seed_offset(v) + v->seed_size) {
        value = key->data + seed_offset(v);
        size = v->seed_size;
    } else return compat_error(BAD_KEY);
    if (length) *length = size;
    if (!buf) return 1;
    if (capacity < size) return compat_error(BAD_ARGUMENT);
    memcpy(buf, value, size);
    return 1;
}

int EVP_PKEY_encapsulate_init(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]) {
    if (!ctx || !ctx->key || ctx->variant->family != ML_KEM || (params && params->key)) return compat_error(BAD_ARGUMENT);
    return init(ctx, ENCAPSULATE);
}

int EVP_PKEY_decapsulate_init(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]) {
    if (!ctx || !ctx->key || ctx->variant->family != ML_KEM || ctx->key->length < ctx->variant->private_size || (params && params->key))
        return compat_error(BAD_ARGUMENT);
    return init(ctx, DECAPSULATE);
}

int EVP_PKEY_encapsulate(EVP_PKEY_CTX *ctx, unsigned char *wrapped, size_t *wrappedlen,
                         unsigned char *secret, size_t *secretlen) {
    if (!ctx || ctx->operation != ENCAPSULATE) return compat_error(BAD_ARGUMENT);
    const struct variant *v = ctx->variant;
    if (!wrapped) {
        if (wrappedlen) *wrappedlen = v->output_size;
        if (secretlen) *secretlen = 32;
        return 1;
    }
    if (!wrappedlen || !secretlen || !secret || *wrappedlen < v->output_size || *secretlen < 32)
        return compat_error(BAD_ARGUMENT);
    if (!bhash_compat_mlkem_encapsulate(v->profile, (uintptr_t)public_key(v, ctx->key),
                                        (uintptr_t)wrapped, (uintptr_t)secret))
        return compat_error(BAD_KEY);
    *wrappedlen = v->output_size;
    *secretlen = 32;
    return 1;
}

int EVP_PKEY_decapsulate(EVP_PKEY_CTX *ctx, unsigned char *secret, size_t *secretlen,
                         const unsigned char *wrapped, size_t wrappedlen) {
    if (!ctx || ctx->operation != DECAPSULATE || !secretlen || !wrapped ||
        wrappedlen != ctx->variant->output_size) return compat_error(BAD_ARGUMENT);
    if (secret) {
        if (*secretlen < 32) return compat_error(BAD_ARGUMENT);
        if (!bhash_compat_mlkem_decapsulate(ctx->variant->profile, (uintptr_t)ctx->key->data,
                                            (uintptr_t)wrapped, (uintptr_t)secret))
            return compat_error(BAD_KEY);
    }
    *secretlen = 32;
    return 1;
}


struct evp_signature_st {
    const struct variant *variant;
};

EVP_SIGNATURE *EVP_SIGNATURE_fetch(OSSL_LIB_CTX *libctx, const char *name, const char *propq) {
    if (!libctx && (!propq || !*propq)) {
        for (size_t i = 0; i < sizeof(variants)/sizeof(variants[0]); i++) {
            if (variants[i].family != ML_KEM && compat_same_name(name, variants[i].name)) {
                EVP_SIGNATURE *sig = malloc(sizeof(*sig));
                if (sig) sig->variant = &variants[i];
                else compat_error(NO_MEMORY);
                return sig;
            }
        }
    }
    compat_error(BAD_ARGUMENT);
    return NULL;
}

void EVP_SIGNATURE_free(EVP_SIGNATURE *sig) { free(sig); }

static int signature_init(EVP_PKEY_CTX *ctx, EVP_SIGNATURE *sig, const OSSL_PARAM params[], enum operation op) {
    if (!ctx || !ctx->key || ctx->variant->family == ML_KEM || (sig && sig->variant != ctx->variant) ||
        (op == SIGN && ctx->key->length < ctx->variant->private_size))
        return compat_error(BAD_KEY);
    init(ctx, op);
    // The bridge receives the length-prefixed context and an operation byte.
    ctx->context[256] = op == SIGN;
    if (params && !EVP_PKEY_CTX_set_params(ctx, params)) {
        ctx->operation = NONE;
        return 0;
    }
    return 1;
}

int EVP_PKEY_sign_init(EVP_PKEY_CTX *ctx) { return signature_init(ctx, NULL, NULL, SIGN); }
int EVP_PKEY_verify_init(EVP_PKEY_CTX *ctx) { return signature_init(ctx, NULL, NULL, VERIFY); }

static int signature_operation(EVP_PKEY_CTX *ctx, const unsigned char *key, const unsigned char *msg,
                               size_t msglen, const unsigned char *sig) {
    if (ctx->variant->family == SLH_DSA)
        return (int)bhash_compat_slh_dsa_operation(ctx->variant->profile, (uintptr_t)key, (uintptr_t)msg,
                                                   msglen, (uintptr_t)sig, (uintptr_t)ctx->context);
    return (int)bhash_compat_mldsa_operation(ctx->variant->profile, (uintptr_t)key, (uintptr_t)msg, msglen,
                                            (uintptr_t)sig, (uintptr_t)ctx->context);
}

int EVP_PKEY_sign_message_init(EVP_PKEY_CTX *ctx, EVP_SIGNATURE *sig, const OSSL_PARAM params[]) {
    return signature_init(ctx, sig, params, SIGN);
}

int EVP_PKEY_verify_message_init(EVP_PKEY_CTX *ctx, EVP_SIGNATURE *sig, const OSSL_PARAM params[]) {
    return signature_init(ctx, sig, params, VERIFY);
}

int EVP_PKEY_sign(EVP_PKEY_CTX *ctx, unsigned char *sig, size_t *siglen, const unsigned char *msg, size_t msglen) {
    if (!ctx || ctx->operation != SIGN || !siglen || (!msg && msglen) || msglen > INT64_MAX)
        return compat_error(BAD_ARGUMENT);
    const struct variant *v = ctx->variant;
    if (sig) {
        if (*siglen < v->output_size) return compat_error(BAD_ARGUMENT);
        if (!signature_operation(ctx, ctx->key->data, msg, msglen, sig))
            return compat_error(BAD_KEY);
    }
    *siglen = v->output_size;
    return 1;
}

int EVP_PKEY_verify(EVP_PKEY_CTX *ctx, const unsigned char *sig, size_t siglen,
                    const unsigned char *msg, size_t msglen) {
    if (!ctx || ctx->operation != VERIFY || !sig || (!msg && msglen) || msglen > INT64_MAX) {
        compat_error(BAD_ARGUMENT);
        return -1;
    }
    const struct variant *v = ctx->variant;
    if (siglen != v->output_size) return 0;
    return signature_operation(ctx, public_key(v, ctx->key), msg, msglen, sig);
}
