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

struct evp_md_st { int size, block; };
static const EVP_MD sha1 = {20, 64};
static const EVP_MD sha256 = {32, 64}, sha384 = {48, 128}, sha512 = {64, 128};

const EVP_MD *compat_digest_by_name(const char *name) {
    if (compat_same_name(name, "SHA1") || compat_same_name(name, "SHA-1")) return &sha1;
    if (compat_same_name(name, "SHA256") || compat_same_name(name, "SHA-256") ||
        compat_same_name(name, "SHA2-256")) return EVP_sha256();
    if (compat_same_name(name, "SHA384") || compat_same_name(name, "SHA-384") ||
        compat_same_name(name, "SHA2-384")) return EVP_sha384();
    if (compat_same_name(name, "SHA512") || compat_same_name(name, "SHA-512") ||
        compat_same_name(name, "SHA2-512")) return EVP_sha512();
    return NULL;
}

const EVP_MD *EVP_sha256(void) { return &sha256; }
const EVP_MD *EVP_sha384(void) { return &sha384; }
const EVP_MD *EVP_sha512(void) { return &sha512; }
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

int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *md, ENGINE *engine) {
    if (!ctx || !md || engine) return compat_error(BAD_DIGEST);
    EVP_MD_CTX_reset(ctx);
    ctx->md = md;
    return (int)bhash_compat_hash((uintptr_t)ctx->work, md->size, 0, 0, 0, 0);
}

int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *data, size_t length) {
    if (!ctx || !ctx->md || (!data && length) || length > UINT64_MAX / 8 - ctx->total)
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
            bhash_compat_hash((uintptr_t)ctx->work, ctx->md->size, (uintptr_t)ctx->tail, block, 0, 0);
            ctx->used = 0;
        }
    }
    return 1;
}

int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *out, unsigned int *size) {
    if (!ctx || !ctx->md || !out) return compat_error(BAD_DIGEST);
    int n = ctx->md->size;
    int ok = (int)bhash_compat_hash((uintptr_t)ctx->work, n, (uintptr_t)ctx->tail,
                                    ctx->used, ctx->total, (uintptr_t)out);
    EVP_MD_CTX_reset(ctx);
    if (size) *size = ok ? (unsigned int)n : 0;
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
    if (type == 3) return compat_ed25519_private(der, length);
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
