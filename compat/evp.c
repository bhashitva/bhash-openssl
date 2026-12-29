#include "internal.h"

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
};

static EVP_MD sha1 = {"SHA1", NID_sha1, 20, 64, bhash_compat_hash};
static EVP_MD sha256 = {"SHA256", NID_sha256, 32, 64, bhash_compat_hash};
static EVP_MD sha384 = {"SHA384", NID_sha384, 48, 128, bhash_compat_hash};
static EVP_MD sha512 = {"SHA512", NID_sha512, 64, 128, bhash_compat_hash};
static EVP_MD sha3_224 = {"SHA3-224", NID_sha3_224, 28, 144, bhash_compat_sha3};
static EVP_MD sha3_256 = {"SHA3-256", NID_sha3_256, 32, 136, bhash_compat_sha3};
static EVP_MD sha3_384 = {"SHA3-384", NID_sha3_384, 48, 104, bhash_compat_sha3};
static EVP_MD sha3_512 = {"SHA3-512", NID_sha3_512, 64, 72, bhash_compat_sha3};

static EVP_MD *digest_by_name(const char *name) {
    static EVP_MD *const digests[] = {&sha1, &sha256, &sha384, &sha512, &sha3_224, &sha3_256, &sha3_384, &sha3_512};
    for (size_t i = 0; i < sizeof(digests) / sizeof(digests[0]); ++i)
        if (compat_same_name(name, digests[i]->name)) return digests[i];
    if (compat_same_name(name, "SHA-1")) return &sha1;
    if (compat_same_name(name, "SHA-256") || compat_same_name(name, "SHA2-256")) return &sha256;
    if (compat_same_name(name, "SHA-384") || compat_same_name(name, "SHA2-384")) return &sha384;
    if (compat_same_name(name, "SHA-512") || compat_same_name(name, "SHA2-512")) return &sha512;
    return NULL;
}

const EVP_MD *compat_digest_by_name(const char *name) { return digest_by_name(name); }
const EVP_MD *EVP_get_digestbyname(const char *name) { return digest_by_name(name); }

const EVP_MD *EVP_sha256(void) { return &sha256; }
const EVP_MD *EVP_sha384(void) { return &sha384; }
const EVP_MD *EVP_sha512(void) { return &sha512; }
const EVP_MD *EVP_sha3_224(void) { return &sha3_224; }
const EVP_MD *EVP_sha3_256(void) { return &sha3_256; }
const EVP_MD *EVP_sha3_384(void) { return &sha3_384; }
const EVP_MD *EVP_sha3_512(void) { return &sha3_512; }

// Built-in digest descriptors have process lifetime, like the MAC and KDF descriptors.
EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *libctx, const char *name, const char *properties) {
    EVP_MD *md = !libctx && (!properties || !*properties) ? digest_by_name(name) : NULL;
    if (!md) compat_error(BAD_DIGEST);
    return md;
}

int EVP_MD_up_ref(EVP_MD *md) { return md != NULL; }
void EVP_MD_free(EVP_MD *md) { (void)md; }
int EVP_MD_is_a(const EVP_MD *md, const char *name) { return md && digest_by_name(name) == md; }
const char *EVP_MD_get0_name(const EVP_MD *md) { return md ? md->name : NULL; }
int EVP_MD_get_type(const EVP_MD *md) { return md ? md->type : NID_undef; }
int EVP_MD_get_size(const EVP_MD *md) { return md ? md->size : -1; }
int EVP_MD_get_block_size(const EVP_MD *md) { return md ? md->block : -1; }

EVP_MD_CTX *EVP_MD_CTX_new(void) {
    EVP_MD_CTX *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) compat_error(NO_MEMORY);
    return ctx;
}

int EVP_MD_CTX_reset(EVP_MD_CTX *ctx) {
    if (!ctx) return 0;
    EVP_PKEY_CTX_free(ctx->pctx);
    compat_clear(ctx, sizeof(*ctx));
    return 1;
}

void EVP_MD_CTX_free(EVP_MD_CTX *ctx) {
    EVP_MD_CTX_reset(ctx);
    free(ctx);
}

const EVP_MD *EVP_MD_CTX_get0_md(const EVP_MD_CTX *ctx) { return ctx ? ctx->md : NULL; }

int EVP_MD_CTX_get_size_ex(const EVP_MD_CTX *ctx) {
    return EVP_MD_get_size(EVP_MD_CTX_get0_md(ctx));
}

EVP_MD *EVP_MD_CTX_get1_md(EVP_MD_CTX *ctx) {
    return ctx && ctx->md ? digest_by_name(ctx->md->name) : NULL;
}

int EVP_MD_CTX_copy_ex(EVP_MD_CTX *out, const EVP_MD_CTX *in) {
    // Signing contexts own a separate key context and cannot be copied by value.
    if (!out || !in || !in->md || in->pctx) return compat_error(BAD_DIGEST);
    if (out != in) {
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
    return EVP_DigestInit_ex(ctx, md, NULL);
}

int EVP_DigestInit_ex2(EVP_MD_CTX *ctx, const EVP_MD *md, const OSSL_PARAM params[]) {
    if (params && params->key) return compat_error(BAD_DIGEST);
    return EVP_DigestInit_ex(ctx, md, NULL);
}

int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *md, ENGINE *engine) {
    if (!ctx || engine) return compat_error(BAD_DIGEST);
    if (!md) md = ctx->md;
    if (!md) return compat_error(BAD_DIGEST);
    EVP_MD_CTX_reset(ctx);
    ctx->md = md;
    return (int)md->hash((uintptr_t)ctx->work, md->size, 0, 0, 0, 0);
}

int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *data, size_t length) {
    if (!ctx || !ctx->md || ctx->finalized || (!data && length) || length > UINT64_MAX / 8 - ctx->total)
        return compat_error(BAD_DIGEST);
    const unsigned char *bytes = data;
    size_t block = ctx->md->block;
    ctx->total += length;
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

int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *out, unsigned int *size) {
    if (!ctx || !ctx->md || ctx->finalized || !out) return compat_error(BAD_DIGEST);
    const EVP_MD *md = ctx->md;
    int n = md->size;
    int ok = (int)md->hash((uintptr_t)ctx->work, n, (uintptr_t)ctx->tail,
                           ctx->used, ctx->total, (uintptr_t)out);
    EVP_MD_CTX_reset(ctx);
    ctx->md = md;
    ctx->finalized = 1;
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
        ok = ok && EVP_PKEY_CTX_set_signature_md(next, md ? md : EVP_sha256()) &&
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
    const EVP_MD *md = mdname ? compat_digest_by_name(mdname) : NULL;
    if (mdname && !md) return compat_error(BAD_DIGEST);
    return digest_signature_init(ctx, pctx, libctx, propq, key, md, params, 1);
}

int EVP_DigestVerifyInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const char *mdname, OSSL_LIB_CTX *libctx,
                            const char *propq, EVP_PKEY *key, const OSSL_PARAM params[]) {
    const EVP_MD *md = mdname ? compat_digest_by_name(mdname) : NULL;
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
    if (!type) {
        compat_error(BAD_KEY);
        return NULL;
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
    key->length = length;
    key->der = key->data;
    key->der_length = length;
    memcpy(key->der, der, length);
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
        free(key);
    }
}

int EVP_PKEY_get_id(const EVP_PKEY *key) { return key ? key->type : 0; }
