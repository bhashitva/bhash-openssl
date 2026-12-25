#include "internal.h"

struct evp_md_st { int size, block; };
static const EVP_MD sha256 = {32, 64}, sha384 = {48, 128}, sha512 = {64, 128};

const EVP_MD *EVP_sha256(void) { return &sha256; }
const EVP_MD *EVP_sha384(void) { return &sha384; }
const EVP_MD *EVP_sha512(void) { return &sha512; }
int EVP_MD_get_size(const EVP_MD *md) { return md ? md->size : -1; }
int EVP_MD_get_block_size(const EVP_MD *md) { return md ? md->block : -1; }

struct evp_md_ctx_st {
    const EVP_MD *md;
    uint64_t work[208];
    unsigned char tail[128];
    size_t used, total;
};

EVP_MD_CTX *EVP_MD_CTX_new(void) {
    EVP_MD_CTX *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) compat_error(NO_MEMORY);
    return ctx;
}

int EVP_MD_CTX_reset(EVP_MD_CTX *ctx) {
    if (!ctx) return 0;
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
    EVP_MD_CTX ctx;
    int ok = EVP_DigestInit_ex(&ctx, md, engine) && EVP_DigestUpdate(&ctx, data, length)
             && EVP_DigestFinal_ex(&ctx, out, size);
    EVP_MD_CTX_reset(&ctx);
    return ok;
}

EVP_PKEY *compat_key(const unsigned char *der, size_t length) {
    static const int types[] = {0, EVP_PKEY_RSA, EVP_PKEY_EC, EVP_PKEY_ED25519, EVP_PKEY_ML_DSA_65,
                                EVP_PKEY_ML_DSA_44, EVP_PKEY_ML_DSA_87};
    int type = (int)bhash_compat_key_type((uintptr_t)der, length);
    if (!type) {
        compat_error(BAD_KEY);
        return NULL;
    }
    EVP_PKEY *key = malloc(sizeof(*key) + length);
    if (!key) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    atomic_init(&key->refs, 1);
    key->type = types[type];
    key->length = length;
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
        compat_clear(key->der, key->length);
        free(key);
    }
}

int EVP_PKEY_get_id(const EVP_PKEY *key) { return key ? key->type : 0; }
