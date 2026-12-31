#include "internal.h"
#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/provider.h>

int compat_same_name(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        char c = *a++;
        char d = *b++;
        if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
        if (d >= 'a' && d <= 'z') d -= 'a' - 'A';
        if (c != d) return 0;
    }
    return *a == *b;
}

typedef int64_t (*hash_function)(uintptr_t, int64_t, uintptr_t, int64_t, int64_t, uintptr_t);

struct evp_md_st {
    const char *name;
    int type, size, block;
    hash_function hash;
    OSSL_LIB_CTX *owner;
};

static EVP_MD sha1 = {"SHA1", NID_sha1, 20, 64, bhash_compat_hash, NULL};
static EVP_MD sha256 = {"SHA256", NID_sha256, 32, 64, bhash_compat_hash, NULL};
static EVP_MD sha384 = {"SHA384", NID_sha384, 48, 128, bhash_compat_hash, NULL};
static EVP_MD sha512 = {"SHA512", NID_sha512, 64, 128, bhash_compat_hash, NULL};
static EVP_MD sha3_224 = {"SHA3-224", NID_sha3_224, 28, 144, bhash_compat_sha3, NULL};
static EVP_MD sha3_256 = {"SHA3-256", NID_sha3_256, 32, 136, bhash_compat_sha3, NULL};
static EVP_MD sha3_384 = {"SHA3-384", NID_sha3_384, 48, 104, bhash_compat_sha3, NULL};
static EVP_MD sha3_512 = {"SHA3-512", NID_sha3_512, 64, 72, bhash_compat_sha3, NULL};

static EVP_MD shake128 = {"SHAKE-128", NID_shake128, 0, 168, NULL, NULL};
static EVP_MD shake256 = {"SHAKE-256", NID_shake256, 0, 136, NULL, NULL};

static EVP_MD *const digests[] = {
    &sha1, &sha256, &sha384, &sha512, &sha3_224, &sha3_256, &sha3_384, &sha3_512, &shake128, &shake256
};

static EVP_CIPHER cbc128 = {"AES-128-CBC", "AES128", 16, EVP_CIPH_CBC_MODE, NULL};
static EVP_CIPHER cbc192 = {"AES-192-CBC", "AES192", 24, EVP_CIPH_CBC_MODE, NULL};
static EVP_CIPHER cbc256 = {"AES-256-CBC", "AES256", 32, EVP_CIPH_CBC_MODE, NULL};
static EVP_CIPHER aes128 = {"AES-128-GCM", "id-aes128-GCM", 16, EVP_CIPH_GCM_MODE, NULL};
static EVP_CIPHER aes192 = {"AES-192-GCM", "id-aes192-GCM", 24, EVP_CIPH_GCM_MODE, NULL};
static EVP_CIPHER aes256 = {"AES-256-GCM", "id-aes256-GCM", 32, EVP_CIPH_GCM_MODE, NULL};
static EVP_CIPHER chacha = {"ChaCha20-Poly1305", NULL, 32, EVP_CIPH_STREAM_CIPHER, NULL};

const EVP_CIPHER *EVP_aes_128_cbc(void) { return &cbc128; }
const EVP_CIPHER *EVP_aes_192_cbc(void) { return &cbc192; }
const EVP_CIPHER *EVP_aes_256_cbc(void) { return &cbc256; }
const EVP_CIPHER *EVP_aes_128_gcm(void) { return &aes128; }
const EVP_CIPHER *EVP_aes_192_gcm(void) { return &aes192; }
const EVP_CIPHER *EVP_aes_256_gcm(void) { return &aes256; }
const EVP_CIPHER *EVP_chacha20_poly1305(void) { return &chacha; }

static EVP_CIPHER *const ciphers[] = {
    &cbc128, &cbc192, &cbc256, &aes128, &aes192, &aes256, &chacha
};

static EVP_MAC hmac = {"HMAC", NULL};
static EVP_KDF hkdf = {OSSL_KDF_NAME_HKDF, "HMAC-based extract-and-expand key derivation", COMPAT_HKDF, NULL};
static EVP_KDF pbkdf2 = {OSSL_KDF_NAME_PBKDF2, "Password-based key derivation with HMAC", COMPAT_PBKDF2, NULL};
static EVP_KDF *const kdfs[] = {&hkdf, &pbkdf2};

// The low bits distinguish an unused fallback from an automatic activation.
// Each explicit load adds one reference independently of the fallback.
enum { FALLBACK_PENDING = 1, FALLBACK_ACTIVE = 2, LOAD_REFERENCE = 4 };

struct ossl_provider_st {
    OSSL_LIB_CTX *owner;
    atomic_uint state;
};

// Each context owns a stable set of methods. A fetched method or active
// operation keeps its context alive until the last reference is released.
struct ossl_lib_ctx_st {
    atomic_uint refs;
    struct compat_property *properties;
    OSSL_PROVIDER provider;
    EVP_MD digests[sizeof(digests) / sizeof(digests[0])];
    EVP_CIPHER ciphers[sizeof(ciphers) / sizeof(ciphers[0])];
    EVP_MAC hmac;
    EVP_KDF kdfs[sizeof(kdfs) / sizeof(kdfs[0])];
};

static OSSL_LIB_CTX global_context = {.provider = {.state = FALLBACK_PENDING}};

OSSL_PROVIDER *compat_default_provider(OSSL_LIB_CTX *ctx) {
    return ctx ? &ctx->provider : &global_context.provider;
}

const char *OSSL_PROVIDER_get0_name(const OSSL_PROVIDER *prov) {
    return prov ? "default" : NULL;
}

int OSSL_PROVIDER_available(OSSL_LIB_CTX *libctx, const char *name) {
    if (!name) return 0;
    OSSL_PROVIDER *prov = compat_default_provider(libctx);
    unsigned state = FALLBACK_PENDING;
    if (atomic_compare_exchange_strong(&prov->state, &state, FALLBACK_ACTIVE))
        state = FALLBACK_ACTIVE;
    return state != 0 && !strcmp(name, OSSL_PROVIDER_get0_name(prov));
}

OSSL_PROVIDER *OSSL_PROVIDER_load(OSSL_LIB_CTX *libctx, const char *name) {
    OSSL_PROVIDER *prov = compat_default_provider(libctx);
    if (!name || strcmp(name, OSSL_PROVIDER_get0_name(prov))) {
        // A failed explicit load also consumes the chance to auto-load.
        unsigned pending = FALLBACK_PENDING;
        atomic_compare_exchange_strong(&prov->state, &pending, 0);
        compat_error(BAD_CONFIGURATION);
        return NULL;
    }
    unsigned state = atomic_load(&prov->state);
    for (;;) {
        if (state > UINT_MAX - LOAD_REFERENCE) {
            compat_error(BAD_CONFIGURATION);
            return NULL;
        }
        unsigned next = state == FALLBACK_PENDING ? LOAD_REFERENCE : state + LOAD_REFERENCE;
        if (atomic_compare_exchange_weak(&prov->state, &state, next)) break;
    }
    compat_libctx_up_ref(libctx);
    return prov;
}

int OSSL_PROVIDER_unload(OSSL_PROVIDER *prov) {
    if (!prov) return 0;
    unsigned state = atomic_load(&prov->state);
    do {
        if (state < LOAD_REFERENCE) return 0;
    } while (!atomic_compare_exchange_weak(&prov->state, &state, state - LOAD_REFERENCE));
    OSSL_LIB_CTX_free(prov->owner);
    return 1;
}

struct compat_property **compat_default_properties(OSSL_LIB_CTX *ctx) {
    return ctx ? &ctx->properties : &global_context.properties;
}

static void init_methods(OSSL_LIB_CTX *ctx) {
    for (size_t i = 0; i < sizeof(digests) / sizeof(digests[0]); ++i) {
        ctx->digests[i] = *digests[i];
        ctx->digests[i].owner = ctx;
    }
    for (size_t i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); ++i) {
        ctx->ciphers[i] = *ciphers[i];
        ctx->ciphers[i].owner = ctx;
    }
    ctx->hmac = hmac;
    ctx->hmac.owner = ctx;
    for (size_t i = 0; i < sizeof(kdfs) / sizeof(kdfs[0]); ++i) {
        ctx->kdfs[i] = *kdfs[i];
        ctx->kdfs[i].owner = ctx;
    }
}

// Keep the process-wide fetched methods distinct from the legacy descriptors
// returned by EVP_sha256(), EVP_aes_128_cbc() and similar accessors.
static OSSL_LIB_CTX *method_context(OSSL_LIB_CTX *ctx) {
    if (ctx) return ctx;
    static atomic_flag initializing = ATOMIC_FLAG_INIT;
    static atomic_bool ready;
    if (!atomic_load(&ready)) {
        if (!atomic_flag_test_and_set(&initializing)) {
            init_methods(&global_context);
            atomic_store(&ready, 1);
        } else {
            while (!atomic_load(&ready)) { }
        }
    }
    return &global_context;
}

OSSL_LIB_CTX *OSSL_LIB_CTX_new(void) {
    OSSL_LIB_CTX *ctx = malloc(sizeof(*ctx));
    if (!ctx) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    atomic_init(&ctx->refs, 1);
    ctx->properties = NULL;
    ctx->provider.owner = ctx;
    atomic_init(&ctx->provider.state, FALLBACK_PENDING);
    init_methods(ctx);
    return ctx;
}

void OSSL_LIB_CTX_free(OSSL_LIB_CTX *ctx) {
    if (ctx && ctx != &global_context && atomic_fetch_sub(&ctx->refs, 1) == 1) {
        EVP_set_default_properties(ctx, NULL);
        free(ctx);
    }
}

static EVP_MD *digest_by_name(OSSL_LIB_CTX *ctx, const char *name) {
    if (compat_same_name(name, "SHAKE128")) name = "SHAKE-128";
    else if (compat_same_name(name, "SHAKE256")) name = "SHAKE-256";
    else if (compat_same_name(name, "SHA-1")) name = "SHA1";
    else if (compat_same_name(name, "SHA-256") || compat_same_name(name, "SHA2-256")) name = "SHA256";
    else if (compat_same_name(name, "SHA-384") || compat_same_name(name, "SHA2-384")) name = "SHA384";
    else if (compat_same_name(name, "SHA-512") || compat_same_name(name, "SHA2-512")) name = "SHA512";
    for (size_t i = 0; i < sizeof(digests) / sizeof(digests[0]); ++i) {
        EVP_MD *md = ctx ? &ctx->digests[i] : digests[i];
        if (compat_same_name(name, md->name)) return md;
    }
    return NULL;
}

EVP_MD *compat_digest_in_context(OSSL_LIB_CTX *ctx, const char *name) {
    return digest_by_name(method_context(ctx), name);
}

const EVP_MD *compat_digest_by_name(const char *name) { return digest_by_name(NULL, name); }
const EVP_MD *EVP_get_digestbyname(const char *name) { return compat_digest_by_name(name); }

const EVP_MD *EVP_sha256(void) { return &sha256; }
const EVP_MD *EVP_sha384(void) { return &sha384; }
const EVP_MD *EVP_sha512(void) { return &sha512; }
const EVP_MD *EVP_sha3_224(void) { return &sha3_224; }
const EVP_MD *EVP_sha3_256(void) { return &sha3_256; }
const EVP_MD *EVP_sha3_384(void) { return &sha3_384; }
const EVP_MD *EVP_sha3_512(void) { return &sha3_512; }
const EVP_MD *EVP_shake128(void) { return &shake128; }
const EVP_MD *EVP_shake256(void) { return &shake256; }

EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *libctx, const char *name, const char *properties) {
    EVP_MD *md = compat_properties_match(libctx, properties) ? compat_digest_in_context(libctx, name) : NULL;
    if (!EVP_MD_up_ref(md)) compat_error(BAD_DIGEST);
    return md;
}

int EVP_CIPHER_is_a(const EVP_CIPHER *cipher, const char *name) {
    return cipher && (compat_same_name(cipher->name, name) || compat_same_name(cipher->alias, name));
}

EVP_CIPHER *EVP_CIPHER_fetch(OSSL_LIB_CTX *libctx, const char *algorithm, const char *properties) {
    if (compat_properties_match(libctx, properties)) {
        OSSL_LIB_CTX *ctx = method_context(libctx);
        for (size_t i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); ++i) {
            EVP_CIPHER *cipher = &ctx->ciphers[i];
            if (EVP_CIPHER_is_a(cipher, algorithm)) {
                EVP_CIPHER_up_ref(cipher);
                return cipher;
            }
        }
    }
    compat_error(BAD_CIPHER);
    return NULL;
}

EVP_MAC *EVP_MAC_fetch(OSSL_LIB_CTX *libctx, const char *algorithm, const char *properties) {
    EVP_MAC *mac = &method_context(libctx)->hmac;
    if (compat_properties_match(libctx, properties) && EVP_MAC_is_a(mac, algorithm)) {
        EVP_MAC_up_ref(mac);
        return mac;
    }
    compat_error(BAD_MAC);
    return NULL;
}

EVP_KDF *EVP_KDF_fetch(OSSL_LIB_CTX *libctx, const char *algorithm, const char *properties) {
    if (compat_properties_match(libctx, properties)) {
        OSSL_LIB_CTX *ctx = method_context(libctx);
        for (size_t i = 0; i < sizeof(kdfs) / sizeof(kdfs[0]); ++i) {
            EVP_KDF *kdf = &ctx->kdfs[i];
            if (EVP_KDF_is_a(kdf, algorithm)) {
                EVP_KDF_up_ref(kdf);
                return kdf;
            }
        }
    }
    compat_error(BAD_KDF);
    return NULL;
}

const OSSL_PROVIDER *EVP_MD_get0_provider(const EVP_MD *md) {
    return md && md->owner ? compat_default_provider(md->owner) : NULL;
}

const OSSL_PROVIDER *EVP_CIPHER_get0_provider(const EVP_CIPHER *cipher) {
    return cipher && cipher->owner ? compat_default_provider(cipher->owner) : NULL;
}

const OSSL_PROVIDER *EVP_MAC_get0_provider(const EVP_MAC *mac) {
    return mac ? compat_default_provider(mac->owner) : NULL;
}

const OSSL_PROVIDER *EVP_KDF_get0_provider(const EVP_KDF *kdf) {
    return kdf ? compat_default_provider(kdf->owner) : NULL;
}

const OSSL_PROVIDER *EVP_PKEY_get0_provider(const EVP_PKEY *key) {
    return key ? compat_default_provider(key->owner) : NULL;
}

int compat_libctx_up_ref(OSSL_LIB_CTX *ctx) {
    if (ctx && ctx != &global_context) atomic_fetch_add(&ctx->refs, 1);
    return 1;
}

int EVP_MD_up_ref(EVP_MD *md) {
    return md && compat_libctx_up_ref(md->owner);
}

void EVP_MD_free(EVP_MD *md) {
    if (md) OSSL_LIB_CTX_free(md->owner);
}

int EVP_CIPHER_up_ref(EVP_CIPHER *cipher) {
    return cipher && compat_libctx_up_ref(cipher->owner);
}

void EVP_CIPHER_free(EVP_CIPHER *cipher) {
    if (cipher) OSSL_LIB_CTX_free(cipher->owner);
}

int EVP_MAC_up_ref(EVP_MAC *mac) {
    return mac && compat_libctx_up_ref(mac->owner);
}

void EVP_MAC_free(EVP_MAC *mac) {
    if (mac) OSSL_LIB_CTX_free(mac->owner);
}

int EVP_KDF_up_ref(EVP_KDF *kdf) {
    return kdf && compat_libctx_up_ref(kdf->owner);
}

void EVP_KDF_free(EVP_KDF *kdf) {
    if (kdf) OSSL_LIB_CTX_free(kdf->owner);
}

int EVP_MD_is_a(const EVP_MD *md, const char *name) {
    const EVP_MD *match = compat_digest_by_name(name);
    return md && match && md->type == match->type;
}

const char *EVP_MD_get0_name(const EVP_MD *md) { return md ? md->name : NULL; }
int EVP_MD_get_type(const EVP_MD *md) { return md ? md->type : NID_undef; }
int EVP_MD_xof(const EVP_MD *md) { return md && md->size == 0; }
unsigned long EVP_MD_get_flags(const EVP_MD *md) { return EVP_MD_xof(md) ? EVP_MD_FLAG_XOF : 0; }
int EVP_MD_get_size(const EVP_MD *md) { return md ? md->size : -1; }
int EVP_MD_get_block_size(const EVP_MD *md) { return md ? md->block : -1; }

static const OSSL_PARAM digest_params[] = {
    OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, NULL),
    OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
    OSSL_PARAM_int(OSSL_DIGEST_PARAM_XOF, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM xof_params[] = {
    OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_XOFLEN, NULL),
    OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, NULL),
    OSSL_PARAM_END
};

const OSSL_PARAM *EVP_MD_gettable_params(const EVP_MD *md) { return md ? digest_params : NULL; }
const OSSL_PARAM *EVP_MD_gettable_ctx_params(const EVP_MD *md) { return EVP_MD_xof(md) ? xof_params : NULL; }
const OSSL_PARAM *EVP_MD_settable_ctx_params(const EVP_MD *md) { return EVP_MD_gettable_ctx_params(md); }
const OSSL_PARAM *EVP_MD_CTX_gettable_params(EVP_MD_CTX *ctx) {
    return EVP_MD_gettable_ctx_params(EVP_MD_CTX_get0_md(ctx));
}
const OSSL_PARAM *EVP_MD_CTX_settable_params(EVP_MD_CTX *ctx) {
    return EVP_MD_settable_ctx_params(EVP_MD_CTX_get0_md(ctx));
}

static int set_size(OSSL_PARAM *p, size_t size) {
    p->return_size = sizeof(size);
    if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER) return 0;
    if (!p->data) return 1;
    if (p->data_size == sizeof(unsigned int) && size <= UINT_MAX) {
        unsigned int value = (unsigned int)size;
        memcpy(p->data, &value, sizeof(value));
        return 1;
    }
    if (p->data_size != sizeof(size)) return 0;
    memcpy(p->data, &size, sizeof(size));
    return 1;
}

int EVP_MD_get_params(const EVP_MD *md, OSSL_PARAM params[]) {
    if (!md) return compat_error(BAD_DIGEST);
    for (OSSL_PARAM *p = params; p && p->key; ++p) {
        if (!strcmp(p->key, OSSL_DIGEST_PARAM_SIZE)) {
            if (!set_size(p, (size_t)md->size)) return compat_error(BAD_ARGUMENT);
        } else if (!strcmp(p->key, OSSL_DIGEST_PARAM_BLOCK_SIZE)) {
            if (!set_size(p, (size_t)md->block)) return compat_error(BAD_ARGUMENT);
        } else if (!strcmp(p->key, OSSL_DIGEST_PARAM_XOF)) {
            int xof = EVP_MD_xof(md);
            p->return_size = sizeof(xof);
            if (p->data_type != OSSL_PARAM_INTEGER || (p->data && p->data_size != sizeof(xof)))
                return compat_error(BAD_ARGUMENT);
            if (p->data) memcpy(p->data, &xof, sizeof(xof));
        }
    }
    return 1;
}

static int length_param(const char *key) {
    return !strcmp(key, OSSL_DIGEST_PARAM_XOFLEN) || !strcmp(key, OSSL_DIGEST_PARAM_SIZE);
}

int EVP_MD_CTX_get_params(EVP_MD_CTX *ctx, OSSL_PARAM params[]) {
    if (!ctx || !EVP_MD_xof(ctx->md)) return compat_error(BAD_DIGEST);
    for (OSSL_PARAM *p = params; p && p->key; ++p)
        if (length_param(p->key) && !set_size(p, ctx->xoflen)) return compat_error(BAD_ARGUMENT);
    return 1;
}

int EVP_MD_CTX_set_params(EVP_MD_CTX *ctx, const OSSL_PARAM params[]) {
    if (!ctx || !EVP_MD_xof(ctx->md) || ctx->phase != ABSORBING) return compat_error(BAD_DIGEST);
    size_t length = ctx->xoflen;
    for (const OSSL_PARAM *p = params; p && p->key; ++p) {
        if (!length_param(p->key)) continue;
        if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER || !p->data) return compat_error(BAD_ARGUMENT);
        if (p->data_size == sizeof(unsigned int)) {
            unsigned int value;
            memcpy(&value, p->data, sizeof(value));
            length = value;
        } else if (p->data_size == sizeof(length)) {
            memcpy(&length, p->data, sizeof(length));
        } else return compat_error(BAD_ARGUMENT);
    }
    ctx->xoflen = length;
    return 1;
}

int EVP_MD_CTX_ctrl(EVP_MD_CTX *ctx, int cmd, int p1, void *p2) {
    (void)p2;
    if (cmd != EVP_MD_CTRL_XOF_LEN || p1 < 0) return compat_error(BAD_ARGUMENT);
    size_t length = (size_t)p1;
    OSSL_PARAM params[] = {OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_XOFLEN, &length), OSSL_PARAM_END};
    return EVP_MD_CTX_set_params(ctx, params);
}

EVP_MD_CTX *EVP_MD_CTX_new(void) {
    EVP_MD_CTX *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) compat_error(NO_MEMORY);
    return ctx;
}

int EVP_MD_CTX_reset(EVP_MD_CTX *ctx) {
    if (!ctx) return 0;
    EVP_PKEY_CTX_free(ctx->pctx);
    EVP_MD_free((EVP_MD *)ctx->md);
    compat_clear(ctx, sizeof(*ctx));
    return 1;
}

void EVP_MD_CTX_free(EVP_MD_CTX *ctx) {
    EVP_MD_CTX_reset(ctx);
    free(ctx);
}

const EVP_MD *EVP_MD_CTX_get0_md(const EVP_MD_CTX *ctx) { return ctx ? ctx->md : NULL; }

int EVP_MD_CTX_get_size_ex(const EVP_MD_CTX *ctx) {
    if (!ctx || !EVP_MD_xof(ctx->md)) return EVP_MD_get_size(EVP_MD_CTX_get0_md(ctx));
    return ctx->xoflen && ctx->xoflen <= INT_MAX ? (int)ctx->xoflen : -1;
}

EVP_MD *EVP_MD_CTX_get1_md(EVP_MD_CTX *ctx) {
    EVP_MD *md = ctx ? (EVP_MD *)ctx->md : NULL;
    return EVP_MD_up_ref(md) ? md : NULL;
}

int EVP_MD_CTX_copy_ex(EVP_MD_CTX *out, const EVP_MD_CTX *in) {
    // Signing contexts own a separate key context and cannot be copied by value.
    if (!out || !in || !in->md || in->pctx) return compat_error(BAD_DIGEST);
    if (out != in) {
        EVP_MD_up_ref((EVP_MD *)in->md);
        EVP_MD_CTX_reset(out);
        *out = *in;
    }
    return 1;
}

int EVP_MD_CTX_copy(EVP_MD_CTX *out, const EVP_MD_CTX *in) { return EVP_MD_CTX_copy_ex(out, in); }

EVP_MD_CTX *EVP_MD_CTX_dup(const EVP_MD_CTX *in) {
    EVP_MD_CTX *out = EVP_MD_CTX_new();
    if (out && !EVP_MD_CTX_copy_ex(out, in)) {
        EVP_MD_CTX_free(out);
        return NULL;
    }
    return out;
}

int EVP_DigestInit(EVP_MD_CTX *ctx, const EVP_MD *md) {
    if (!md) EVP_MD_CTX_reset(ctx);
    else if (ctx) ctx->xoflen = SIZE_MAX;
    return EVP_DigestInit_ex(ctx, md, NULL);
}

int EVP_DigestInit_ex2(EVP_MD_CTX *ctx, const EVP_MD *md, const OSSL_PARAM params[]) {
    if (!EVP_DigestInit_ex(ctx, md, NULL)) return 0;
    if (!params || !params->key || EVP_MD_CTX_set_params(ctx, params)) return 1;
    EVP_MD_CTX_reset(ctx);
    return 0;
}

int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *md, ENGINE *engine) {
    if (!ctx || engine) return compat_error(BAD_DIGEST);
    if (!md) md = ctx->md;
    if (!md) return compat_error(BAD_DIGEST);
    // Reinitializing the same XOF clears the sponge but preserves its configured length.
    size_t xoflen = ctx->md == md ? ctx->xoflen : SIZE_MAX;
    EVP_MD_up_ref((EVP_MD *)md);
    EVP_MD_CTX_reset(ctx);
    ctx->md = md;
    if (EVP_MD_xof(md)) {
        ctx->xoflen = xoflen;
        return (int)bhash_compat_shake((uintptr_t)ctx->work, md->block, 0, 0, 0, 0);
    }
    return (int)md->hash((uintptr_t)ctx->work, md->size, 0, 0, 0, 0);
}

int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *data, size_t length) {
    if (!ctx || !ctx->md || ctx->phase != ABSORBING || (!data && length) || length > UINT64_MAX / 8 - ctx->total)
        return compat_error(BAD_DIGEST);
    const unsigned char *bytes = data;
    size_t block = ctx->md->block;
    ctx->total += length;
    if (EVP_MD_xof(ctx->md)) {
        if (!length) return 1;
        return (int)bhash_compat_shake((uintptr_t)ctx->work, block, (uintptr_t)data, length, 0, 0);
    }
    while (length) {
        size_t take = block - ctx->used;
        if (take > length) take = length;
        memcpy(ctx->tail + ctx->used, bytes, take);
        bytes += take;
        length -= take;
        ctx->used += take;
        if (ctx->used == block) {
            if (!ctx->md->hash((uintptr_t)ctx->work, ctx->md->size, (uintptr_t)ctx->tail, block, 0, 0))
                return compat_error(BAD_DIGEST);
            ctx->used = 0;
        }
    }
    return 1;
}

static int shake_output(EVP_MD_CTX *ctx, unsigned char *out, size_t length, int final) {
    if (!ctx || !EVP_MD_xof(ctx->md) || ctx->phase == FINALIZED ||
        (final && ctx->phase != ABSORBING) || (!out && length) || length > INT64_MAX)
        return compat_error(BAD_DIGEST);
    if (length && !bhash_compat_shake((uintptr_t)ctx->work, ctx->md->block, 0, 0, (uintptr_t)out, length))
        return compat_error(BAD_DIGEST);
    if (final) {
        compat_clear(ctx->work, sizeof(ctx->work));
        ctx->xoflen = length;
        ctx->phase = FINALIZED;
    } else if (length) {
        ctx->phase = SQUEEZING;
    }
    return 1;
}

int EVP_DigestFinalXOF(EVP_MD_CTX *ctx, unsigned char *out, size_t length) {
    return shake_output(ctx, out, length, 1);
}

int EVP_DigestSqueeze(EVP_MD_CTX *ctx, unsigned char *out, size_t length) {
    return shake_output(ctx, out, length, 0);
}

int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *out, unsigned int *size) {
    if (!ctx || !ctx->md || ctx->phase != ABSORBING || !out) return compat_error(BAD_DIGEST);
    const EVP_MD *md = ctx->md;
    if (EVP_MD_xof(md)) {
        int length = EVP_MD_CTX_get_size_ex(ctx);
        if (length < 0) return compat_error(BAD_DIGEST);
        int ok = EVP_DigestFinalXOF(ctx, out, (size_t)length);
        if (size) *size = ok ? (unsigned int)length : 0;
        return ok;
    }
    int n = md->size;
    int ok = (int)md->hash((uintptr_t)ctx->work, n, (uintptr_t)ctx->tail,
                           ctx->used, ctx->total, (uintptr_t)out);
    // Final_ex retains the method for a subsequent DigestInit_ex with NULL.
    EVP_PKEY_CTX_free(ctx->pctx);
    ctx->pctx = NULL;
    compat_clear(ctx->work, sizeof(ctx->work));
    compat_clear(ctx->tail, sizeof(ctx->tail));
    ctx->used = ctx->total = 0;
    ctx->phase = FINALIZED;
    if (size) *size = ok ? (unsigned int)n : 0;
    return ok;
}

int EVP_DigestFinal(EVP_MD_CTX *ctx, unsigned char *out, unsigned int *size) {
    int ok = EVP_DigestFinal_ex(ctx, out, size);
    EVP_MD_CTX_reset(ctx);
    return ok;
}

int EVP_Q_digest(OSSL_LIB_CTX *libctx, const char *name, const char *properties, const void *data,
                 size_t length, unsigned char *out, size_t *size) {
    EVP_MD *md = EVP_MD_fetch(libctx, name, properties);
    unsigned int actual = 0;
    int ok = md && EVP_Digest(data, length, out, &actual, md, NULL);
    EVP_MD_free(md);
    if (size) *size = actual;
    return ok;
}

int EVP_Digest(const void *data, size_t length, unsigned char *out, unsigned int *size,
               const EVP_MD *md, ENGINE *engine) {
    EVP_MD_CTX ctx = {0};
    int ok = EVP_DigestInit_ex(&ctx, md, engine) && EVP_DigestUpdate(&ctx, data, length)
             && EVP_DigestFinal_ex(&ctx, out, size);
    EVP_MD_CTX_reset(&ctx);
    return ok;
}

static int digest_signature_init(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, OSSL_LIB_CTX *libctx,
                                 const char *propq, EVP_PKEY *key, const EVP_MD *md, const OSSL_PARAM params[], int sign) {
    if (!ctx) return compat_error(BAD_ARGUMENT);
    EVP_PKEY_CTX *next = EVP_PKEY_CTX_new_from_pkey(libctx, key, propq);
    if (!next) return 0;
    int ok;
    if (key->type == EVP_PKEY_RSA || key->type == EVP_PKEY_EC) {
        ok = sign ? EVP_PKEY_sign_init(next) : EVP_PKEY_verify_init(next);
        ok = ok && EVP_PKEY_CTX_set_signature_md(next, md ? md : compat_digest_in_context(libctx, "SHA256")) &&
             (!params || EVP_PKEY_CTX_set_params(next, params)) &&
             EVP_PKEY_CTX_get_signature_md(next, &md) && EVP_DigestInit_ex(ctx, md, NULL);
    } else {
        ok = !md && (sign ? EVP_PKEY_sign_message_init(next, NULL, params)
                          : EVP_PKEY_verify_message_init(next, NULL, params));
        if (ok) EVP_MD_CTX_reset(ctx);
    }
    if (!ok) {
        EVP_PKEY_CTX_free(next);
        return 0;
    }
    ctx->pctx = next;
    if (pctx) *pctx = next;
    return 1;
}

int EVP_DigestSignInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const EVP_MD *md, ENGINE *engine, EVP_PKEY *key) {
    if (engine) return compat_error(BAD_DIGEST);
    return digest_signature_init(ctx, pctx, NULL, NULL, key, md, NULL, 1);
}

int EVP_DigestVerifyInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const EVP_MD *md, ENGINE *engine, EVP_PKEY *key) {
    if (engine) return compat_error(BAD_DIGEST);
    return digest_signature_init(ctx, pctx, NULL, NULL, key, md, NULL, 0);
}

int EVP_DigestSignInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const char *mdname, OSSL_LIB_CTX *libctx,
                          const char *propq, EVP_PKEY *key, const OSSL_PARAM params[]) {
    const EVP_MD *md = mdname ? compat_digest_in_context(libctx, mdname) : NULL;
    if (mdname && !md) return compat_error(BAD_DIGEST);
    return digest_signature_init(ctx, pctx, libctx, propq, key, md, params, 1);
}

int EVP_DigestVerifyInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const char *mdname, OSSL_LIB_CTX *libctx,
                            const char *propq, EVP_PKEY *key, const OSSL_PARAM params[]) {
    const EVP_MD *md = mdname ? compat_digest_in_context(libctx, mdname) : NULL;
    if (mdname && !md) return compat_error(BAD_DIGEST);
    return digest_signature_init(ctx, pctx, libctx, propq, key, md, params, 0);
}

int EVP_DigestSignUpdate(EVP_MD_CTX *ctx, const void *data, size_t length) {
    if (!ctx || !compat_digest_operation(ctx->pctx, 1)) return compat_error(BAD_ARGUMENT);
    return EVP_DigestUpdate(ctx, data, length);
}

int EVP_DigestVerifyUpdate(EVP_MD_CTX *ctx, const void *data, size_t length) {
    if (!ctx || !compat_digest_operation(ctx->pctx, 0)) return compat_error(BAD_ARGUMENT);
    return EVP_DigestUpdate(ctx, data, length);
}

// Finalize a copy so callers can continue updating the original digest.
static int digest_signature_final(EVP_MD_CTX *ctx, unsigned char *sig, size_t *siglen, int sign) {
    if (!ctx || !compat_digest_operation(ctx->pctx, sign)) return compat_error(BAD_ARGUMENT);
    if (sign && !sig) return EVP_PKEY_sign(ctx->pctx, NULL, siglen, NULL, 0);
    EVP_MD_CTX copy = *ctx;
    copy.pctx = NULL;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int size;
    int ok = EVP_DigestFinal_ex(&copy, digest, &size);
    if (ok) {
        ok = sign ? EVP_PKEY_sign(ctx->pctx, sig, siglen, digest, size)
                  : EVP_PKEY_verify(ctx->pctx, sig, *siglen, digest, size);
    }
    compat_clear(digest, sizeof(digest));
    return ok;
}

int EVP_DigestSignFinal(EVP_MD_CTX *ctx, unsigned char *sig, size_t *siglen) {
    return digest_signature_final(ctx, sig, siglen, 1);
}

int EVP_DigestVerifyFinal(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen) {
    return digest_signature_final(ctx, (unsigned char *)sig, &siglen, 0);
}

int EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sig, size_t *siglen, const unsigned char *msg, size_t msglen) {
    if (ctx && ctx->md) {
        if (sig && !EVP_DigestSignUpdate(ctx, msg, msglen)) return 0;
        return EVP_DigestSignFinal(ctx, sig, siglen);
    }
    return EVP_PKEY_sign(ctx ? ctx->pctx : NULL, sig, siglen, msg, msglen);
}

int EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen,
                     const unsigned char *msg, size_t msglen) {
    if (ctx && ctx->md) {
        if (!EVP_DigestVerifyUpdate(ctx, msg, msglen)) return 0;
        return EVP_DigestVerifyFinal(ctx, sig, siglen);
    }
    return EVP_PKEY_verify(ctx ? ctx->pctx : NULL, sig, siglen, msg, msglen);
}

EVP_PKEY *compat_key(const unsigned char *der, size_t length) {
    static const int types[] = {0, EVP_PKEY_RSA, EVP_PKEY_EC, EVP_PKEY_ED25519, EVP_PKEY_ML_DSA_65,
                                EVP_PKEY_ML_DSA_44, EVP_PKEY_ML_DSA_87};
    int type = (int)bhash_compat_key_type((uintptr_t)der, length);
    int rsa_size = 0;
    if (type == 0 || type == 1) {
        rsa_size = (int)bhash_compat_rsa_private_size((uintptr_t)der, length);
        type = rsa_size ? 1 : 0;
    }
    if (!type) {
        // The TLS key classifier only recognizes P-256 and P-384.
        EVP_PKEY *ec = compat_ec_private(der, length);
        if (!ec) compat_error(BAD_KEY);
        return ec;
    }
    if (type >= 4) return compat_mldsa_key(types[type], (const unsigned char *)bhash_compat_mldsa_seed((uintptr_t)der, length));
    if (type == 2) return compat_ec_private(der, length);
    if (type == 3) return compat_25519_decode(der, length, 0);
    EVP_PKEY *key = calloc(1, sizeof(*key) + length);
    if (!key) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    atomic_init(&key->refs, 1);
    key->type = types[type];
    key->rsa_size = rsa_size;
    key->length = length;
    key->der = key->data;
    key->der_length = length;
    memcpy(key->der, der, length);
    return key;
}

EVP_PKEY *compat_key_with_context(EVP_PKEY *key, OSSL_LIB_CTX *libctx) {
    if (key) {
        compat_libctx_up_ref(libctx);
        key->owner = libctx;
    }
    return key;
}

int EVP_PKEY_up_ref(EVP_PKEY *key) {
    if (!key) return 0;
    atomic_fetch_add(&key->refs, 1);
    return 1;
}

void EVP_PKEY_free(EVP_PKEY *key) {
    if (key && atomic_fetch_sub(&key->refs, 1) == 1) {
        compat_clear(key->data, key->length);
        if (key->der) compat_clear(key->der, key->der_length);
        OSSL_LIB_CTX_free(key->owner);
        free(key);
    }
}

int EVP_PKEY_get_id(const EVP_PKEY *key) { return key ? key->type : 0; }
