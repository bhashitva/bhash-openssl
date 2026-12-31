#include "internal.h"
#include <openssl/core_names.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <stdarg.h>

enum family { ML_KEM, ML_DSA, SLH_DSA, RSA_KEY, EC_KEY, ED25519_KEY, X25519_KEY };

struct variant {
    const char *name;
    int id, profile;
    size_t public_size, private_size, output_size;
    size_t seed_size, public_offset;
    enum family family;
    unsigned char tls_oid;
};

static const struct variant variants[] = {
    {"X25519", EVP_PKEY_X25519, 0, 32, 32, 32, 0, 32, X25519_KEY, 0},
    {"ED25519", EVP_PKEY_ED25519, 0, 32, 32, 64, 0, 32, ED25519_KEY, 0},
    {"EC", EVP_PKEY_EC, 0, 0, 0, 0, 0, 0, EC_KEY, 0},
    {"RSA", EVP_PKEY_RSA, 0, 0, 0, 0, 0, 0, RSA_KEY, 0},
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

enum operation { NONE, KEYGEN, IMPORT, ENCAPSULATE, DECAPSULATE, SIGN, VERIFY, DERIVE };
struct evp_pkey_ctx_st {
    OSSL_LIB_CTX *libctx;
    char *propq;
    EVP_SIGNATURE *signature;
    const struct variant *variant;
    EVP_PKEY *key;
    enum operation operation;
    struct rsa_options rsa;
    int rsa_bits;
    size_t ec_size;
    EVP_PKEY *peer;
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

static const struct variant *by_name(OSSL_LIB_CTX *libctx, const char *name, const char *propq) {
    if (!compat_properties_match(libctx, propq)) return NULL;
    for (size_t i = 0; i < sizeof(variants) / sizeof(variants[0]); ++i)
        if (compat_same_name(name, variants[i].name)) return &variants[i];
    return NULL;
}

const char *EVP_PKEY_get0_type_name(const EVP_PKEY *key) {
    if (!key) return NULL;
    const struct variant *v = by_id(key->type);
    if (v) return v->name;
    switch (key->type) {
        case EVP_PKEY_RSA: return "RSA";
        case EVP_PKEY_EC: return "EC";
        default: return NULL;
    }
}

int EVP_PKEY_is_a(const EVP_PKEY *key, const char *name) {
    return compat_same_name(name, EVP_PKEY_get0_type_name(key));
}

int EVP_PKEY_get_bits(const EVP_PKEY *key) {
    if (!key) return 0;
    if (key->type == EVP_PKEY_EC) return key->ec_size == 66 ? 521 : (int)(8 * key->ec_size);
    if (key->type == EVP_PKEY_X25519) return 253;
    if (key->type == EVP_PKEY_ED25519) return 256;
    return key->type == EVP_PKEY_RSA ? key->rsa_size * 8 : 0;
}

int EVP_PKEY_get_size(const EVP_PKEY *key) {
    const struct variant *v = key ? by_id(key->type) : NULL;
    if (!v) return 0;
    if (v->family == EC_KEY) return key->ec_size == 66 ? 139 : (int)(2 * key->ec_size + 8);
    if (v->family == RSA_KEY) return key->rsa_size;
    return (int)v->output_size;
}

static EVP_PKEY_CTX *new_context(OSSL_LIB_CTX *libctx, const struct variant *v, EVP_PKEY *key, const char *propq) {
    if (!v) {
        compat_error(BAD_KEY);
        return NULL;
    }
    EVP_PKEY_CTX *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    if (propq) {
        size_t size = strlen(propq) + 1;
        ctx->propq = malloc(size);
        if (!ctx->propq) {
            free(ctx);
            compat_error(NO_MEMORY);
            return NULL;
        }
        memcpy(ctx->propq, propq, size);
    }
    compat_libctx_up_ref(libctx);
    ctx->libctx = libctx;
    ctx->variant = v;
    if (key) EVP_PKEY_up_ref(key);
    ctx->key = key;
    return ctx;
}

EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_name(OSSL_LIB_CTX *libctx, const char *name, const char *propq) {
    const struct variant *v = by_name(libctx, name, propq);
    if (v) return new_context(libctx, v, NULL, propq);
    compat_error(BAD_ARGUMENT);
    return NULL;
}

EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX *libctx, EVP_PKEY *key, const char *propq) {
    if (!key || !compat_properties_match(libctx, propq)) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    return new_context(libctx, by_id(key->type), key, propq);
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
    if (!compat_properties_match(NULL, NULL)) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    return new_context(NULL, by_id(id), NULL, NULL);
}

OSSL_LIB_CTX *EVP_PKEY_CTX_get0_libctx(EVP_PKEY_CTX *ctx) {
    return ctx ? ctx->libctx : NULL;
}

const char *EVP_PKEY_CTX_get0_propq(const EVP_PKEY_CTX *ctx) {
    return ctx ? ctx->propq : NULL;
}

static void assign_digest(const EVP_MD **slot, const EVP_MD *md) {
    if (md == *slot) return;
    EVP_MD_up_ref((EVP_MD *)md);
    EVP_MD_free((EVP_MD *)*slot);
    *slot = md;
}

void EVP_PKEY_CTX_free(EVP_PKEY_CTX *ctx) {
    if (!ctx) return;
    EVP_PKEY_free(ctx->peer);
    EVP_PKEY_free(ctx->key);
    EVP_SIGNATURE_free(ctx->signature);
    assign_digest(&ctx->rsa.digest, NULL);
    assign_digest(&ctx->rsa.mgf, NULL);
    OSSL_LIB_CTX_free(ctx->libctx);
    free(ctx->propq);
    compat_clear(ctx, sizeof(*ctx));
    free(ctx);
}

static int init(EVP_PKEY_CTX *ctx, enum operation op) {
    if (!ctx) return compat_error(BAD_ARGUMENT);
    compat_clear(ctx->seed, sizeof(ctx->seed));
    ctx->seeded = 0;
    memset(ctx->context, 0, sizeof(ctx->context));
    EVP_PKEY_free(ctx->peer);
    ctx->peer = NULL;
    EVP_SIGNATURE_free(ctx->signature);
    ctx->signature = NULL;
    ctx->ec_size = 0;
    ctx->rsa_bits = 2048;
    ctx->operation = op;
    assign_digest(&ctx->rsa.digest, NULL);
    assign_digest(&ctx->rsa.mgf, NULL);
    ctx->rsa = (struct rsa_options){.padding = RSA_PKCS1_PADDING, .saltlen = RSA_PSS_SALTLEN_AUTO_DIGEST_MAX};
    return 1;
}

int EVP_PKEY_keygen_init(EVP_PKEY_CTX *ctx) { return init(ctx, KEYGEN); }
int EVP_PKEY_fromdata_init(EVP_PKEY_CTX *ctx) {
    if (ctx && ctx->variant->family == RSA_KEY) return compat_error(BAD_ARGUMENT);
    return init(ctx, IMPORT);
}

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

static int digest_operation(const EVP_PKEY_CTX *ctx) {
    return ctx && (ctx->variant->family == RSA_KEY || ctx->variant->family == EC_KEY) &&
           (ctx->operation == SIGN || ctx->operation == VERIFY);
}

static int rsa_operation(const EVP_PKEY_CTX *ctx) {
    return ctx && ctx->variant->family == RSA_KEY && (ctx->operation == SIGN || ctx->operation == VERIFY);
}

static int rsa_digest(const EVP_MD *md) {
    int type = EVP_MD_get_type(md);
    return type == NID_sha256 || type == NID_sha384 || type == NID_sha512;
}

static int set_rsa_bits(EVP_PKEY_CTX *ctx, size_t bits) {
    if (!ctx || ctx->variant->family != RSA_KEY || ctx->operation != KEYGEN ||
        (bits != 2048 && bits != 3072 && bits != 4096))
        return compat_error(BAD_ARGUMENT);
    ctx->rsa_bits = (int)bits;
    return 1;
}

int EVP_PKEY_CTX_set_rsa_keygen_bits(EVP_PKEY_CTX *ctx, int bits) {
    return set_rsa_bits(ctx, (size_t)bits);
}

int EVP_PKEY_CTX_set_signature_md(EVP_PKEY_CTX *ctx, const EVP_MD *md) {
    if (!digest_operation(ctx) || !rsa_digest(md)) return compat_error(BAD_DIGEST);
    assign_digest(&ctx->rsa.digest, md);
    return 1;
}

int EVP_PKEY_CTX_get_signature_md(EVP_PKEY_CTX *ctx, const EVP_MD **md) {
    if (!digest_operation(ctx) || !md) return compat_error(BAD_ARGUMENT);
    *md = ctx->rsa.digest;
    return 1;
}

int EVP_PKEY_CTX_set_rsa_padding(EVP_PKEY_CTX *ctx, int padding) {
    if (!rsa_operation(ctx) || (padding != RSA_PKCS1_PADDING && padding != RSA_PKCS1_PSS_PADDING))
        return compat_error(BAD_ARGUMENT);
    ctx->rsa.padding = padding;
    return 1;
}

int EVP_PKEY_CTX_get_rsa_padding(EVP_PKEY_CTX *ctx, int *padding) {
    if (!rsa_operation(ctx) || !padding) return compat_error(BAD_ARGUMENT);
    *padding = ctx->rsa.padding;
    return 1;
}

static int rsa_salt_limit(const EVP_PKEY_CTX *ctx, const EVP_MD *digest) {
    return ctx->key->rsa_size - (digest ? EVP_MD_get_size(digest) : 32) - 2;
}

int EVP_PKEY_CTX_set_rsa_pss_saltlen(EVP_PKEY_CTX *ctx, int saltlen) {
    if (!rsa_operation(ctx) || ctx->rsa.padding != RSA_PKCS1_PSS_PADDING ||
        saltlen < RSA_PSS_SALTLEN_AUTO_DIGEST_MAX || saltlen > rsa_salt_limit(ctx, ctx->rsa.digest)) return compat_error(BAD_ARGUMENT);
    ctx->rsa.saltlen = saltlen;
    return 1;
}

int EVP_PKEY_CTX_get_rsa_pss_saltlen(EVP_PKEY_CTX *ctx, int *saltlen) {
    if (!rsa_operation(ctx) || ctx->rsa.padding != RSA_PKCS1_PSS_PADDING || !saltlen)
        return compat_error(BAD_ARGUMENT);
    *saltlen = ctx->rsa.saltlen;
    return 1;
}

int EVP_PKEY_CTX_set_rsa_mgf1_md(EVP_PKEY_CTX *ctx, const EVP_MD *md) {
    if (!rsa_operation(ctx) || ctx->rsa.padding != RSA_PKCS1_PSS_PADDING || !rsa_digest(md))
        return compat_error(BAD_ARGUMENT);
    assign_digest(&ctx->rsa.mgf, md);
    return 1;
}

int EVP_PKEY_CTX_get_rsa_mgf1_md(EVP_PKEY_CTX *ctx, const EVP_MD **md) {
    if (!rsa_operation(ctx) || ctx->rsa.padding != RSA_PKCS1_PSS_PADDING || !md)
        return compat_error(BAD_ARGUMENT);
    *md = ctx->rsa.mgf ? ctx->rsa.mgf : ctx->rsa.digest;
    return 1;
}

static int rsa_keygen_params(EVP_PKEY_CTX *ctx, const OSSL_PARAM *p) {
    if (p[1].key || strcmp(p->key, OSSL_PKEY_PARAM_RSA_BITS) || !p->data ||
        (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER && p->data_type != OSSL_PARAM_INTEGER))
        return compat_error(BAD_ARGUMENT);
    size_t bits = 0;
    if (p->data_size != sizeof(unsigned int) && p->data_size != sizeof(bits)) return compat_error(BAD_ARGUMENT);
    memcpy(&bits, p->data, p->data_size);
    return set_rsa_bits(ctx, bits);
}

static int rsa_signature_params(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]) {
    struct rsa_options next = ctx->rsa;
    int pss_setting = 0;
    for (const OSSL_PARAM *p = params; p->key; ++p) {
        if (!p->data) return compat_error(BAD_ARGUMENT);
        int number = 0;
        char name[32] = {0};
        if (p->data_type == OSSL_PARAM_UTF8_STRING) {
            size_t length = p->data_size ? p->data_size : strlen(p->data);
            if (length >= sizeof(name)) return compat_error(BAD_ARGUMENT);
            memcpy(name, p->data, length);
        } else if (p->data_type == OSSL_PARAM_INTEGER && p->data_size == sizeof(number)) {
            memcpy(&number, p->data, sizeof(number));
        } else return compat_error(BAD_ARGUMENT);

        if (!strcmp(p->key, OSSL_SIGNATURE_PARAM_DIGEST) || !strcmp(p->key, OSSL_SIGNATURE_PARAM_MGF1_DIGEST)) {
            const EVP_MD *md = compat_digest_in_context(ctx->libctx, name);
            if (!rsa_digest(md)) return compat_error(BAD_DIGEST);
            if (!strcmp(p->key, OSSL_SIGNATURE_PARAM_DIGEST)) next.digest = md;
            else {
                next.mgf = md;
                pss_setting = 1;
            }
        } else if (!strcmp(p->key, OSSL_SIGNATURE_PARAM_PAD_MODE)) {
            if (compat_same_name(name, OSSL_PKEY_RSA_PAD_MODE_PKCSV15)) number = RSA_PKCS1_PADDING;
            if (compat_same_name(name, OSSL_PKEY_RSA_PAD_MODE_PSS)) number = RSA_PKCS1_PSS_PADDING;
            if (number != RSA_PKCS1_PADDING && number != RSA_PKCS1_PSS_PADDING) return compat_error(BAD_ARGUMENT);
            next.padding = number;
        } else if (!strcmp(p->key, OSSL_SIGNATURE_PARAM_PSS_SALTLEN)) {
            if (p->data_type == OSSL_PARAM_UTF8_STRING) {
                if (compat_same_name(name, "digest")) number = RSA_PSS_SALTLEN_DIGEST;
                else if (compat_same_name(name, "max")) number = RSA_PSS_SALTLEN_MAX;
                else if (compat_same_name(name, "auto")) number = RSA_PSS_SALTLEN_AUTO;
                else if (compat_same_name(name, "auto-digestmax")) number = RSA_PSS_SALTLEN_AUTO_DIGEST_MAX;
                else {
                    char *end;
                    long value = strtol(name, &end, 10);
                    if (end == name || *end || value < 0 || value > rsa_salt_limit(ctx, next.digest)) return compat_error(BAD_ARGUMENT);
                    number = (int)value;
                }
            }
            if (number < RSA_PSS_SALTLEN_AUTO_DIGEST_MAX || number > rsa_salt_limit(ctx, next.digest)) return compat_error(BAD_ARGUMENT);
            next.saltlen = number;
            pss_setting = 1;
        } else return compat_error(BAD_ARGUMENT);
    }
    if (pss_setting && next.padding != RSA_PKCS1_PSS_PADDING) return compat_error(BAD_ARGUMENT);
    assign_digest(&ctx->rsa.digest, next.digest);
    assign_digest(&ctx->rsa.mgf, next.mgf);
    ctx->rsa = next;
    return 1;
}


int EVP_PKEY_CTX_set_group_name(EVP_PKEY_CTX *ctx, const char *name) {
    if (!ctx || ctx->variant->family != EC_KEY || ctx->operation != KEYGEN)
        return compat_error(BAD_ARGUMENT);
    size_t width = compat_ec_group(name);
    if (!width) return compat_error(BAD_ARGUMENT);
    ctx->ec_size = width;
    return 1;
}

int EVP_PKEY_CTX_set_ec_paramgen_curve_nid(EVP_PKEY_CTX *ctx, int nid) {
    if (nid == NID_X9_62_prime256v1) return EVP_PKEY_CTX_set_group_name(ctx, "prime256v1");
    if (nid == NID_secp384r1) return EVP_PKEY_CTX_set_group_name(ctx, "secp384r1");
    if (nid == NID_secp521r1) return EVP_PKEY_CTX_set_group_name(ctx, "secp521r1");
    return compat_error(BAD_ARGUMENT);
}

static const char *param_name_string(const OSSL_PARAM *p, char name[32]) {
    if (!p->data || p->data_type != OSSL_PARAM_UTF8_STRING) return NULL;
    size_t length = p->data_size ? p->data_size : strlen(p->data);
    if (length >= 32) return NULL;
    memcpy(name, p->data, length);
    name[length] = 0;
    return name;
}

static int ec_params(EVP_PKEY_CTX *ctx, const OSSL_PARAM *p) {
    char name[32];
    if (p[1].key || !param_name_string(p, name)) return compat_error(BAD_ARGUMENT);
    if (!strcmp(p->key, OSSL_PKEY_PARAM_GROUP_NAME)) return EVP_PKEY_CTX_set_group_name(ctx, name);
    if (!strcmp(p->key, OSSL_SIGNATURE_PARAM_DIGEST))
        return EVP_PKEY_CTX_set_signature_md(ctx, compat_digest_in_context(ctx->libctx, name));
    return compat_error(BAD_ARGUMENT);
}

static int ec_fromdata(EVP_PKEY_CTX *ctx, EVP_PKEY **key, int selection, const OSSL_PARAM *params) {
    if (selection != EVP_PKEY_PUBLIC_KEY) return compat_error(BAD_ARGUMENT);
    const OSSL_PARAM *point = NULL;
    size_t width = 0;
    for (const OSSL_PARAM *p = params; p->key; ++p) {
        if (!strcmp(p->key, OSSL_PKEY_PARAM_GROUP_NAME) && !width) {
            char name[32];
            width = compat_ec_group(param_name_string(p, name));
            if (!width) return compat_error(BAD_ARGUMENT);
        } else if (!strcmp(p->key, OSSL_PKEY_PARAM_PUB_KEY) && !point && p->data_type == OSSL_PARAM_OCTET_STRING) {
            point = p;
        } else return compat_error(BAD_ARGUMENT);
    }
    if (!width || !point) return compat_error(BAD_ARGUMENT);
    EVP_PKEY *next = compat_ec_public(point->data, point->data_size, width);
    if (!next) return compat_error(BAD_KEY);
    EVP_PKEY_free(*key);
    *key = compat_key_with_context(next, ctx->libctx);
    return 1;
}

static const unsigned char *public_key(const struct variant *v, const EVP_PKEY *key);

int EVP_PKEY_derive_init_ex(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]) {
    if (!ctx || !ctx->key || !ctx->key->der || (params && params->key) ||
        (ctx->variant->family != EC_KEY && ctx->variant->family != X25519_KEY))
        return compat_error(BAD_ARGUMENT);
    return init(ctx, DERIVE);
}

int EVP_PKEY_derive_init(EVP_PKEY_CTX *ctx) { return EVP_PKEY_derive_init_ex(ctx, NULL); }

int EVP_PKEY_derive_set_peer_ex(EVP_PKEY_CTX *ctx, EVP_PKEY *peer, int validate_peer) {
    // EC points are checked on import. X25519 rejects an all-zero result during derivation.
    (void)validate_peer;
    if (!ctx || ctx->operation != DERIVE || !peer || peer->type != ctx->key->type ||
        peer->ec_size != ctx->key->ec_size || !EVP_PKEY_up_ref(peer)) return compat_error(BAD_KEY);
    EVP_PKEY_free(ctx->peer);
    ctx->peer = peer;
    return 1;
}

int EVP_PKEY_derive_set_peer(EVP_PKEY_CTX *ctx, EVP_PKEY *peer) {
    return EVP_PKEY_derive_set_peer_ex(ctx, peer, 1);
}

int EVP_PKEY_derive(EVP_PKEY_CTX *ctx, unsigned char *secret, size_t *length) {
    if (!ctx || ctx->operation != DERIVE || !ctx->peer || !length) return compat_error(BAD_ARGUMENT);
    if (ctx->variant->family == EC_KEY) return compat_ec_derive(ctx->key, ctx->peer, secret, length);
    if (secret) {
        if (*length < 32) return compat_error(BAD_ARGUMENT);
        const unsigned char *point = public_key(ctx->variant, ctx->peer);
        if (!bhash_compat_x25519((uintptr_t)secret, (uintptr_t)ctx->key->data, (uintptr_t)point))
            return compat_error(BAD_KEY);
    }
    *length = 32;
    return 1;
}

int EVP_PKEY_CTX_set_params(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]) {
    if (!ctx || !params) return compat_error(BAD_ARGUMENT);
    if (!params->key) return 1;
    if (ctx->variant->family == X25519_KEY) return compat_error(BAD_ARGUMENT);
    if (ctx->variant->family == ED25519_KEY) {
        char name[32];
        if ((ctx->operation != SIGN && ctx->operation != VERIFY) ||
            params[1].key || strcmp(params->key, OSSL_SIGNATURE_PARAM_INSTANCE) ||
            !compat_same_name(param_name_string(params, name), "Ed25519")) return compat_error(BAD_ARGUMENT);
        return 1;
    }
    if (ctx->variant->family == EC_KEY) return ec_params(ctx, params);
    if (ctx->variant->family == RSA_KEY) {
        if (ctx->operation == KEYGEN) return rsa_keygen_params(ctx, params);
        if (rsa_operation(ctx)) return rsa_signature_params(ctx, params);
        return compat_error(BAD_ARGUMENT);
    }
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

// RFC 8410 uses an absent AlgorithmIdentifier parameter and a nested
// OCTET STRING for the private value. Only the final OID byte differs.
static const unsigned char private_prefix[] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20
};
static const unsigned char public_prefix[] = {
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
};

static int is_25519(int type) {
    return type == EVP_PKEY_ED25519 || type == EVP_PKEY_X25519;
}

static size_t prefix_25519(unsigned char *out, int type, int public_only) {
    size_t size = public_only ? sizeof(public_prefix) : sizeof(private_prefix);
    memcpy(out, public_only ? public_prefix : private_prefix, size);
    out[public_only ? 8 : 11] = type == EVP_PKEY_X25519 ? 0x6e : 0x70;
    return size;
}

static EVP_PKEY *key_25519(const struct variant *v, const unsigned char *secret, const unsigned char *point) {
    size_t raw = secret ? v->private_size + v->public_size : v->public_size;
    size_t der = secret ? sizeof(private_prefix) + v->private_size : 0;
    EVP_PKEY *key = allocate_key(v, raw + der);
    if (!key) return NULL;
    key->length = raw;
    if (secret) {
        memcpy(key->data, secret, v->private_size);
        uintptr_t out = (uintptr_t)(key->data + v->public_offset);
        int ok = v->family == X25519_KEY ? bhash_compat_x25519(out, (uintptr_t)secret, 0)
                                         : bhash_compat_ed25519_public(out, (uintptr_t)secret);
        if (ok) {
            key->der = key->data + raw;
            key->der_length = der;
            size_t prefix = prefix_25519(key->der, v->id, 0);
            memcpy(key->der + prefix, secret, v->private_size);
            return key;
        }
    } else if (point && (v->family == X25519_KEY || bhash_compat_ed25519_point((uintptr_t)point))) {
        memcpy(key->data, point, v->public_size);
        return key;
    }
    EVP_PKEY_free(key);
    compat_error(BAD_KEY);
    return NULL;
}

static EVP_PKEY *generate_25519(const struct variant *v) {
    unsigned char secret[32];
    EVP_PKEY *key = NULL;
    if (bhash_compat_random((uintptr_t)secret, sizeof(secret))) key = key_25519(v, secret, NULL);
    else compat_error(BAD_RANDOM);
    compat_clear(secret, sizeof(secret));
    return key;
}

EVP_PKEY *compat_25519_decode(const unsigned char *der, size_t length, int public_only) {
    if (length != (public_only ? sizeof(public_prefix) : sizeof(private_prefix)) + 32) return NULL;
    int type = der[public_only ? 8 : 11] == 0x6e ? EVP_PKEY_X25519 : EVP_PKEY_ED25519;
    unsigned char prefix[sizeof(private_prefix)];
    size_t size = prefix_25519(prefix, type, public_only);
    if (memcmp(der, prefix, size)) return NULL;
    const struct variant *v = by_id(type);
    return public_only ? key_25519(v, NULL, der + size) : key_25519(v, der + size, NULL);
}

int compat_25519_encode(const EVP_PKEY *key, unsigned char *der, int public_only) {
    if (!public_only) {
        memcpy(der, key->der, key->der_length);
        return (int)key->der_length;
    }
    const struct variant *v = by_id(key->type);
    size_t size = prefix_25519(der, key->type, 1);
    memcpy(der + size, public_key(v, key), v->public_size);
    return (int)(size + v->public_size);
}

static EVP_PKEY *raw_25519(int type, const unsigned char *data, size_t length, int private_key) {
    if (!is_25519(type) || !data || length != 32) {
        compat_error(BAD_KEY);
        return NULL;
    }
    const struct variant *v = by_id(type);
    return private_key ? key_25519(v, data, NULL) : key_25519(v, NULL, data);
}

EVP_PKEY *EVP_PKEY_new_raw_private_key(int type, ENGINE *engine, const unsigned char *data, size_t length) {
    if (engine) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    return raw_25519(type, data, length, 1);
}

EVP_PKEY *EVP_PKEY_new_raw_public_key(int type, ENGINE *engine, const unsigned char *data, size_t length) {
    if (engine) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    return raw_25519(type, data, length, 0);
}

static EVP_PKEY *raw_25519_ex(OSSL_LIB_CTX *libctx, const char *name, const char *propq,
                              const unsigned char *data, size_t length, int private_key) {
    const struct variant *v = by_name(libctx, name, propq);
    if (!v || !is_25519(v->id)) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    return compat_key_with_context(raw_25519(v->id, data, length, private_key), libctx);
}

EVP_PKEY *EVP_PKEY_new_raw_private_key_ex(OSSL_LIB_CTX *libctx, const char *name, const char *propq,
                                           const unsigned char *data, size_t length) {
    return raw_25519_ex(libctx, name, propq, data, length, 1);
}

EVP_PKEY *EVP_PKEY_new_raw_public_key_ex(OSSL_LIB_CTX *libctx, const char *name, const char *propq,
                                          const unsigned char *data, size_t length) {
    return raw_25519_ex(libctx, name, propq, data, length, 0);
}

static int get_raw_25519(const EVP_PKEY *key, unsigned char *data, size_t *length, const char *param) {
    if (!key || !is_25519(key->type) || !length) return compat_error(BAD_KEY);
    return EVP_PKEY_get_octet_string_param(key, param, data, data ? *length : 0, length);
}

int EVP_PKEY_get_raw_public_key(const EVP_PKEY *key, unsigned char *data, size_t *length) {
    return get_raw_25519(key, data, length, OSSL_PKEY_PARAM_PUB_KEY);
}

int EVP_PKEY_get_raw_private_key(const EVP_PKEY *key, unsigned char *data, size_t *length) {
    return get_raw_25519(key, data, length, OSSL_PKEY_PARAM_PRIV_KEY);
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
    EVP_PKEY *next;
    if (is_25519(ctx->variant->id)) {
        next = generate_25519(ctx->variant);
    } else if (ctx->variant->family == EC_KEY) {
        if (!ctx->ec_size) return compat_error(BAD_ARGUMENT);
        next = compat_ec_generate(ctx->ec_size);
    } else if (ctx->variant->family == RSA_KEY) next = compat_rsa_generate(ctx->rsa_bits);
    else next = generate(ctx->variant, ctx->seeded ? ctx->seed : NULL);
    if (!next) return 0;
    EVP_PKEY_free(*key);
    *key = compat_key_with_context(next, ctx->libctx);
    return 1;
}

int EVP_PKEY_keygen(EVP_PKEY_CTX *ctx, EVP_PKEY **key) { return EVP_PKEY_generate(ctx, key); }

EVP_PKEY *EVP_PKEY_Q_keygen(OSSL_LIB_CTX *libctx, const char *propq, const char *type, ...) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, type, propq);
    EVP_PKEY *key = NULL;
    if (ctx && EVP_PKEY_keygen_init(ctx)) {
        int ok = 1;
        if (ctx->variant->family == RSA_KEY) {
            va_list args;
            va_start(args, type);
            size_t bits = va_arg(args, size_t);
            va_end(args);
            ok = set_rsa_bits(ctx, bits);
        }
        if (ctx->variant->family == EC_KEY) {
            va_list args;
            va_start(args, type);
            const char *name = va_arg(args, const char *);
            va_end(args);
            ok = EVP_PKEY_CTX_set_group_name(ctx, name);
        }
        if (ok) EVP_PKEY_generate(ctx, &key);
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

int EVP_PKEY_fromdata(EVP_PKEY_CTX *ctx, EVP_PKEY **key, int selection, OSSL_PARAM params[]) {
    if (!ctx || !key || !params || ctx->operation != IMPORT ||
        (selection != EVP_PKEY_PUBLIC_KEY && selection != EVP_PKEY_PRIVATE_KEY && selection != EVP_PKEY_KEYPAIR))
        return compat_error(BAD_ARGUMENT);
    const struct variant *v = ctx->variant;
    if (v->family == EC_KEY) return ec_fromdata(ctx, key, selection, params);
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
            if (v->family == SLH_DSA || is_25519(v->id) || seed || p->data_size != v->seed_size) return compat_error(BAD_KEY);
            seed = p->data;
        } else return compat_error(BAD_ARGUMENT);
    }
    int public_only = selection == EVP_PKEY_PUBLIC_KEY;
    if (public_only ? (!pub || priv || seed) : (!priv && !seed)) return compat_error(BAD_KEY);
    EVP_PKEY *next;
    if (is_25519(v->id)) {
        next = key_25519(v, priv, pub);
    } else if (seed) {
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
    *key = compat_key_with_context(next, ctx->libctx);
    return 1;
}

int EVP_PKEY_get_octet_string_param(const EVP_PKEY *key, const char *name,
                                    unsigned char *buf, size_t capacity, size_t *length) {
    const struct variant *v = key ? by_id(key->type) : NULL;
    if (!v || v->family == RSA_KEY || !name || (!buf && !length)) return compat_error(BAD_ARGUMENT);
    const unsigned char *value;
    size_t size;
    if (!strcmp(name, OSSL_PKEY_PARAM_PUB_KEY) || !strcmp(name, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) {
        if (v->family == EC_KEY) {
            value = key->data + key->ec_size;
            size = 2 * key->ec_size + 1;
        } else {
            value = public_key(v, key);
            size = v->public_size;
        }
    } else if (v->family == EC_KEY || (is_25519(v->id) && !key->der)) {
        return compat_error(BAD_KEY);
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
    atomic_uint refs;
    OSSL_LIB_CTX *owner;
    const struct variant *variant;
};

EVP_SIGNATURE *EVP_SIGNATURE_fetch(OSSL_LIB_CTX *libctx, const char *name, const char *propq) {
    const struct variant *v = by_name(libctx, name, propq);
    if (!v || (v->family != ED25519_KEY && v->family != ML_DSA && v->family != SLH_DSA)) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    EVP_SIGNATURE *sig = malloc(sizeof(*sig));
    if (!sig) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    atomic_init(&sig->refs, 1);
    compat_libctx_up_ref(libctx);
    sig->owner = libctx;
    sig->variant = v;
    return sig;
}

int EVP_SIGNATURE_up_ref(EVP_SIGNATURE *sig) {
    if (!sig) return 0;
    atomic_fetch_add(&sig->refs, 1);
    return 1;
}

void EVP_SIGNATURE_free(EVP_SIGNATURE *sig) {
    if (!sig || atomic_fetch_sub(&sig->refs, 1) != 1) return;
    OSSL_LIB_CTX_free(sig->owner);
    free(sig);
}

OSSL_PROVIDER *EVP_SIGNATURE_get0_provider(const EVP_SIGNATURE *sig) {
    return sig ? compat_default_provider(sig->owner) : NULL;
}

const char *EVP_SIGNATURE_get0_name(const EVP_SIGNATURE *sig) {
    return sig ? sig->variant->name : NULL;
}

int EVP_SIGNATURE_is_a(const EVP_SIGNATURE *sig, const char *name) {
    return sig && compat_same_name(sig->variant->name, name);
}

static int signature_init(EVP_PKEY_CTX *ctx, EVP_SIGNATURE *sig, const OSSL_PARAM params[], enum operation op) {
    if (!ctx || !ctx->key || ctx->variant->family == ML_KEM || ctx->variant->family == X25519_KEY ||
        (sig && sig->variant != ctx->variant) ||
        (op == SIGN && (ctx->key->length < ctx->variant->private_size ||
                        (ctx->variant->family == ED25519_KEY && !ctx->key->der) ||
                        ((ctx->variant->family == RSA_KEY || ctx->variant->family == EC_KEY) && !ctx->key->der))))
        return compat_error(BAD_KEY);
    init(ctx, op);
    // The bridge receives the length-prefixed context and an operation byte.
    ctx->context[256] = op == SIGN;
    if (params && !EVP_PKEY_CTX_set_params(ctx, params)) {
        ctx->operation = NONE;
        return 0;
    }
    if (sig) {
        EVP_SIGNATURE_up_ref(sig);
        ctx->signature = sig;
    }
    return 1;
}

int EVP_PKEY_sign_init_ex(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]) {
    return signature_init(ctx, NULL, params, SIGN);
}

int EVP_PKEY_verify_init_ex(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]) {
    return signature_init(ctx, NULL, params, VERIFY);
}

int compat_digest_operation(const EVP_PKEY_CTX *ctx, int sign) {
    return digest_operation(ctx) && ctx->operation == (sign ? SIGN : VERIFY);
}

int EVP_PKEY_sign_init(EVP_PKEY_CTX *ctx) { return signature_init(ctx, NULL, NULL, SIGN); }
int EVP_PKEY_verify_init(EVP_PKEY_CTX *ctx) { return signature_init(ctx, NULL, NULL, VERIFY); }

static int signature_operation(EVP_PKEY_CTX *ctx, const unsigned char *key, const unsigned char *msg,
                               size_t msglen, const unsigned char *sig) {
    const struct variant *v = ctx->signature ? ctx->signature->variant : ctx->variant;
    if (v->family == ED25519_KEY) {
        if (ctx->operation == SIGN)
            return (int)bhash_compat_ed25519_sign((uintptr_t)sig, (uintptr_t)key, (uintptr_t)msg, msglen);
        return (int)bhash_compat_ed25519_verify((uintptr_t)sig, (uintptr_t)key, (uintptr_t)msg, msglen);
    }
    if (v->family == SLH_DSA)
        return (int)bhash_compat_slh_dsa_operation(v->profile, (uintptr_t)key, (uintptr_t)msg,
                                                   msglen, (uintptr_t)sig, (uintptr_t)ctx->context);
    return (int)bhash_compat_mldsa_operation(v->profile, (uintptr_t)key, (uintptr_t)msg, msglen,
                                            (uintptr_t)sig, (uintptr_t)ctx->context);
}

int EVP_PKEY_sign_message_init(EVP_PKEY_CTX *ctx, EVP_SIGNATURE *sig, const OSSL_PARAM params[]) {
    if (ctx && (ctx->variant->family == RSA_KEY || ctx->variant->family == EC_KEY))
        return compat_error(BAD_ARGUMENT);
    return signature_init(ctx, sig, params, SIGN);
}

int EVP_PKEY_verify_message_init(EVP_PKEY_CTX *ctx, EVP_SIGNATURE *sig, const OSSL_PARAM params[]) {
    if (ctx && (ctx->variant->family == RSA_KEY || ctx->variant->family == EC_KEY))
        return compat_error(BAD_ARGUMENT);
    return signature_init(ctx, sig, params, VERIFY);
}

int EVP_PKEY_sign(EVP_PKEY_CTX *ctx, unsigned char *sig, size_t *siglen, const unsigned char *msg, size_t msglen) {
    if (!ctx || ctx->operation != SIGN || !siglen || (!msg && msglen) || msglen > INT64_MAX)
        return compat_error(BAD_ARGUMENT);
    const struct variant *v = ctx->variant;
    if (v->family == EC_KEY) {
        size_t maximum = (size_t)EVP_PKEY_get_size(ctx->key);
        if (!sig) {
            *siglen = maximum;
            return 1;
        }
        if (*siglen < maximum) return compat_error(BAD_ARGUMENT);
        return compat_ec_sign(ctx->key, sig, siglen, msg, msglen);
    }
    size_t maximum = (size_t)EVP_PKEY_get_size(ctx->key);
    if (sig) {
        if (*siglen < maximum) return compat_error(BAD_ARGUMENT);
        if (v->family == RSA_KEY) {
            if (!compat_rsa_signature(ctx->key, &ctx->rsa, 1, sig, msg, msglen)) return compat_error(BAD_KEY);
        } else if (!signature_operation(ctx, ctx->key->data, msg, msglen, sig))
            return compat_error(BAD_KEY);
    }
    *siglen = maximum;
    return 1;
}

int EVP_PKEY_verify(EVP_PKEY_CTX *ctx, const unsigned char *sig, size_t siglen,
                    const unsigned char *msg, size_t msglen) {
    if (!ctx || ctx->operation != VERIFY || !sig || (!msg && msglen) || msglen > INT64_MAX) {
        compat_error(BAD_ARGUMENT);
        return -1;
    }
    const struct variant *v = ctx->variant;
    if (v->family == EC_KEY) return compat_ec_verify(ctx->key, sig, siglen, msg, msglen);
    if (siglen != (size_t)EVP_PKEY_get_size(ctx->key)) return 0;
    if (v->family == RSA_KEY)
        return compat_rsa_signature(ctx->key, &ctx->rsa, 0, (unsigned char *)sig, msg, msglen);
    return signature_operation(ctx, public_key(v, ctx->key), msg, msglen, sig);
}
