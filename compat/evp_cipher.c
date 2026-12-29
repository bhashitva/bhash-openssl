#include "internal.h"
#include <openssl/core_names.h>

struct evp_cipher_st {
    const char *name;
    int key_length, mode;
};

static const EVP_CIPHER cbc128 = {"AES-128-CBC", 16, EVP_CIPH_CBC_MODE};
static const EVP_CIPHER cbc192 = {"AES-192-CBC", 24, EVP_CIPH_CBC_MODE};
static const EVP_CIPHER cbc256 = {"AES-256-CBC", 32, EVP_CIPH_CBC_MODE};
static const EVP_CIPHER aes128 = {"AES-128-GCM", 16, EVP_CIPH_GCM_MODE};
static const EVP_CIPHER aes192 = {"AES-192-GCM", 24, EVP_CIPH_GCM_MODE};
static const EVP_CIPHER aes256 = {"AES-256-GCM", 32, EVP_CIPH_GCM_MODE};
static const EVP_CIPHER chacha = {"ChaCha20-Poly1305", 32, EVP_CIPH_STREAM_CIPHER};

const EVP_CIPHER *EVP_aes_128_cbc(void) { return &cbc128; }
const EVP_CIPHER *EVP_aes_192_cbc(void) { return &cbc192; }
const EVP_CIPHER *EVP_aes_256_cbc(void) { return &cbc256; }
const EVP_CIPHER *EVP_aes_128_gcm(void) { return &aes128; }
const EVP_CIPHER *EVP_aes_192_gcm(void) { return &aes192; }
const EVP_CIPHER *EVP_aes_256_gcm(void) { return &aes256; }
const EVP_CIPHER *EVP_chacha20_poly1305(void) { return &chacha; }
const char *EVP_CIPHER_get0_name(const EVP_CIPHER *cipher) { return cipher ? cipher->name : NULL; }
int EVP_CIPHER_get_key_length(const EVP_CIPHER *cipher) { return cipher ? cipher->key_length : 0; }
int EVP_CIPHER_get_iv_length(const EVP_CIPHER *cipher) {
    return !cipher ? 0 : cipher->mode == EVP_CIPH_CBC_MODE ? 16 : 12;
}
int EVP_CIPHER_get_block_size(const EVP_CIPHER *cipher) {
    return !cipher ? 0 : cipher->mode == EVP_CIPH_CBC_MODE ? 16 : 1;
}
int EVP_CIPHER_get_mode(const EVP_CIPHER *cipher) { return cipher ? cipher->mode : 0; }

struct evp_cipher_ctx_st {
    const EVP_CIPHER *cipher;
    // Sized for the largest native cipher workspace.
    uint64_t work[0x190 / sizeof(uint64_t)];
    unsigned char key[32], iv[128], tag[16], pending[16];
    size_t used;
    int padding;
    uint64_t aad_length, data_length;
    int iv_length, tag_length, encrypt, have_key, have_iv, started, finished;
};

EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void) {
    EVP_CIPHER_CTX *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) compat_error(NO_MEMORY);
    return ctx;
}

int EVP_CIPHER_CTX_reset(EVP_CIPHER_CTX *ctx) {
    if (ctx) compat_clear(ctx, sizeof(*ctx));
    return 1;
}

void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx) {
    EVP_CIPHER_CTX_reset(ctx);
    free(ctx);
}

int EVP_CIPHER_CTX_copy(EVP_CIPHER_CTX *out, const EVP_CIPHER_CTX *in) {
    if (!out || !in || !in->cipher) return compat_error(BAD_CIPHER);
    *out = *in;
    return 1;
}

const EVP_CIPHER *EVP_CIPHER_CTX_get0_cipher(const EVP_CIPHER_CTX *ctx) {
    return ctx ? ctx->cipher : NULL;
}

int EVP_CIPHER_CTX_get_key_length(const EVP_CIPHER_CTX *ctx) {
    return EVP_CIPHER_get_key_length(EVP_CIPHER_CTX_get0_cipher(ctx));
}

int EVP_CIPHER_CTX_get_iv_length(const EVP_CIPHER_CTX *ctx) { return ctx ? ctx->iv_length : 0; }
int EVP_CIPHER_CTX_get_block_size(const EVP_CIPHER_CTX *ctx) {
    return EVP_CIPHER_get_block_size(EVP_CIPHER_CTX_get0_cipher(ctx));
}

int EVP_CIPHER_CTX_get_tag_length(const EVP_CIPHER_CTX *ctx) {
    if (!ctx || !ctx->cipher || ctx->cipher->mode == EVP_CIPH_CBC_MODE) return 0;
    return ctx->tag_length ? ctx->tag_length : 16;
}

int EVP_CIPHER_CTX_is_encrypting(const EVP_CIPHER_CTX *ctx) { return ctx && ctx->encrypt; }

int EVP_CIPHER_CTX_set_padding(EVP_CIPHER_CTX *ctx, int pad) {
    if (!ctx || !ctx->cipher) return compat_error(BAD_CIPHER);
    ctx->padding = pad != 0;
    return 1;
}

int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX *ctx, int type, int arg, void *ptr) {
    if (!ctx || !ctx->cipher || ctx->cipher->mode == EVP_CIPH_CBC_MODE || arg <= 0)
        return compat_error(BAD_CIPHER);
    if (type == EVP_CTRL_AEAD_SET_IVLEN) {
        if (ctx->started || ctx->finished || arg > (int)sizeof(ctx->iv)) return compat_error(BAD_CIPHER);
        if (ctx->cipher == &chacha && arg != 12) return compat_error(BAD_CIPHER);
        if (arg != ctx->iv_length) {
            compat_clear(ctx->iv, sizeof(ctx->iv));
            ctx->have_iv = 0;
            ctx->iv_length = arg;
        }
        return 1;
    }
    if (!ptr || arg > (int)sizeof(ctx->tag)) return compat_error(BAD_CIPHER);
    if (type == EVP_CTRL_AEAD_SET_TAG && !ctx->encrypt && !ctx->finished) {
        memcpy(ctx->tag, ptr, arg);
        ctx->tag_length = arg;
        return 1;
    }
    if (type == EVP_CTRL_AEAD_GET_TAG && ctx->encrypt && ctx->finished) {
        memcpy(ptr, ctx->tag, arg);
        return 1;
    }
    return compat_error(BAD_CIPHER);
}

int EVP_CIPHER_CTX_set_params(EVP_CIPHER_CTX *ctx, const OSSL_PARAM params[]) {
    if (!ctx || !ctx->cipher) return compat_error(BAD_CIPHER);
    for (const OSSL_PARAM *p = params; p && p->key; ++p) {
        if (!strcmp(p->key, OSSL_CIPHER_PARAM_PADDING)) {
            unsigned int pad;
            if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER || !p->data || p->data_size != sizeof(pad))
                return compat_error(BAD_CIPHER);
            memcpy(&pad, p->data, sizeof(pad));
            if (!EVP_CIPHER_CTX_set_padding(ctx, pad != 0)) return 0;
        } else if (!strcmp(p->key, OSSL_CIPHER_PARAM_IVLEN)) {
            size_t length;
            if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER || !p->data || p->data_size != sizeof(length))
                return compat_error(BAD_CIPHER);
            memcpy(&length, p->data, sizeof(length));
            if (length > INT_MAX || !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)length, NULL)) return 0;
        } else if (!strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAG)) {
            if (p->data_type != OSSL_PARAM_OCTET_STRING || p->data_size > sizeof(ctx->tag))
                return compat_error(BAD_CIPHER);
            if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)p->data_size, p->data)) return 0;
        } else return compat_error(BAD_CIPHER);
    }
    return 1;
}

int EVP_CIPHER_CTX_get_params(EVP_CIPHER_CTX *ctx, OSSL_PARAM params[]) {
    if (!ctx || !ctx->cipher) return compat_error(BAD_CIPHER);
    for (OSSL_PARAM *p = params; p && p->key; ++p) {
        if (!strcmp(p->key, OSSL_CIPHER_PARAM_PADDING)) {
            unsigned int pad = ctx->padding;
            p->return_size = sizeof(pad);
            if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER || p->data_size < sizeof(pad))
                return compat_error(BAD_CIPHER);
            if (p->data) memcpy(p->data, &pad, sizeof(pad));
        } else if (!strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAG)) {
            if (p->data_type != OSSL_PARAM_OCTET_STRING || p->data_size > sizeof(ctx->tag))
                return compat_error(BAD_CIPHER);
            if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)p->data_size, p->data)) return 0;
            p->return_size = p->data_size;
        } else {
            size_t length;
            if (!strcmp(p->key, OSSL_CIPHER_PARAM_IVLEN)) length = ctx->iv_length;
            else if (!strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAGLEN)) length = EVP_CIPHER_CTX_get_tag_length(ctx);
            else return compat_error(BAD_CIPHER);
            p->return_size = sizeof(length);
            if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER || p->data_size < sizeof(length))
                return compat_error(BAD_CIPHER);
            if (p->data) memcpy(p->data, &length, sizeof(length));
        }
    }
    return 1;
}

int EVP_CipherInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const unsigned char *key,
                       const unsigned char *iv, int enc, const OSSL_PARAM params[]) {
    if (!ctx || (!cipher && !ctx->cipher) || enc < -1 || enc > 1) return compat_error(BAD_CIPHER);
    if (enc == -1) enc = ctx->encrypt;
    if (cipher) {
        // EVP reinitialization preserves the padding flag until an explicit reset.
        int padding = ctx->cipher ? ctx->padding : 1;
        EVP_CIPHER_CTX_reset(ctx);
        ctx->cipher = cipher;
        ctx->iv_length = EVP_CIPHER_get_iv_length(cipher);
        ctx->padding = padding;
    } else if (ctx->started || ctx->finished || ctx->encrypt != enc) {
        // Reuse the key if requested, but never carry a consumed nonce into a new message.
        compat_clear(ctx->work, sizeof(ctx->work));
        compat_clear(ctx->iv, sizeof(ctx->iv));
        compat_clear(ctx->tag, sizeof(ctx->tag));
        compat_clear(ctx->pending, sizeof(ctx->pending));
        ctx->used = 0;
        ctx->aad_length = ctx->data_length = 0;
        ctx->have_iv = ctx->started = ctx->finished = ctx->tag_length = 0;
    }
    ctx->encrypt = enc;
    if (!EVP_CIPHER_CTX_set_params(ctx, params)) return 0;
    if (key) {
        memcpy(ctx->key, key, ctx->cipher->key_length);
        ctx->have_key = 1;
    }
    if (iv) {
        memcpy(ctx->iv, iv, ctx->iv_length);
        ctx->have_iv = 1;
    }
    return 1;
}

int EVP_CipherInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *engine,
                      const unsigned char *key, const unsigned char *iv, int enc) {
    if (engine) return compat_error(BAD_CIPHER);
    return EVP_CipherInit_ex2(ctx, cipher, key, iv, enc, NULL);
}

int EVP_EncryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *engine,
                       const unsigned char *key, const unsigned char *iv) {
    return EVP_CipherInit_ex(ctx, cipher, engine, key, iv, 1);
}

int EVP_DecryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *engine,
                       const unsigned char *key, const unsigned char *iv) {
    return EVP_CipherInit_ex(ctx, cipher, engine, key, iv, 0);
}

int EVP_EncryptInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const unsigned char *key,
                        const unsigned char *iv, const OSSL_PARAM params[]) {
    return EVP_CipherInit_ex2(ctx, cipher, key, iv, 1, params);
}

int EVP_DecryptInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const unsigned char *key,
                        const unsigned char *iv, const OSSL_PARAM params[]) {
    return EVP_CipherInit_ex2(ctx, cipher, key, iv, 0, params);
}

static int start(EVP_CIPHER_CTX *ctx) {
    if (!ctx || !ctx->have_key || !ctx->have_iv || ctx->finished) return compat_error(BAD_CIPHER);
    if (!ctx->started) {
        if (ctx->cipher->mode == EVP_CIPH_CBC_MODE) {
            bhash_compat_cbc_init((uintptr_t)ctx->work, (uintptr_t)ctx->key, ctx->cipher->key_length,
                                  (uintptr_t)ctx->iv);
        } else if (ctx->cipher == &chacha) {
            bhash_compat_chacha_init((uintptr_t)ctx->work, (uintptr_t)ctx->key, (uintptr_t)ctx->iv);
        } else {
            bhash_compat_gcm_init((uintptr_t)ctx->work, (uintptr_t)ctx->key, ctx->cipher->key_length,
                                  (uintptr_t)ctx->iv, ctx->iv_length);
        }
        ctx->started = 1;
    }
    return 1;
}

// An incomplete block, or the last complete block of padded decryption,
// stays in the context. Save the tail before moving in-place input forward.
static int cbc_update(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl) {
    if (!out) return compat_error(BAD_CIPHER);
    size_t total = ctx->used + (size_t)inl;
    size_t reserve = !ctx->encrypt && ctx->padding;
    size_t produced = (total - reserve) & ~(size_t)15;
    if (produced > INT_MAX) return compat_error(BAD_CIPHER);
    if (!produced) {
        memcpy(ctx->pending + ctx->used, in, inl);
        ctx->used = total;
        return 1;
    }

    unsigned char tail[16];
    size_t remaining = total - produced;
    memcpy(tail, in + inl - remaining, remaining);
    memmove(out + ctx->used, in, produced - ctx->used);
    memcpy(out, ctx->pending, ctx->used);
    bhash_compat_cbc_blocks((uintptr_t)ctx->work, (uintptr_t)out, produced, !ctx->encrypt, 0);
    compat_clear(ctx->pending, sizeof(ctx->pending));
    memcpy(ctx->pending, tail, remaining);
    compat_clear(tail, sizeof(tail));
    ctx->used = remaining;
    *outl = (int)produced;
    return 1;
}

static int cbc_final(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl) {
    if (!ctx->padding) return ctx->used == 0;
    if (!out || (!ctx->encrypt && ctx->used != 16)) return 0;
    if (ctx->encrypt) {
        size_t pad = 16 - ctx->used;
        memset(ctx->pending + ctx->used, (int)pad, pad);
    }
    // Only copy the last plaintext block once all padding bytes pass validation.
    int64_t count = bhash_compat_cbc_blocks((uintptr_t)ctx->work, (uintptr_t)ctx->pending,
                                           16, !ctx->encrypt, !ctx->encrypt);
    if (count < 0) return 0;
    memcpy(out, ctx->pending, (size_t)count);
    *outl = (int)count;
    return 1;
}

int EVP_CipherUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl) {
    if (!outl) return compat_error(BAD_CIPHER);
    *outl = 0;
    if (inl < 0 || (inl && !in)) return compat_error(BAD_CIPHER);
    if (!start(ctx)) return 0;
    if (!inl) return 1;
    if (ctx->cipher->mode == EVP_CIPH_CBC_MODE) return cbc_update(ctx, out, outl, in, inl);
    // ChaCha20 reserves block zero for Poly1305. GCM reserves two counter blocks.
    int is_chacha = ctx->cipher == &chacha;
    uint64_t *length = out ? &ctx->data_length : &ctx->aad_length;
    uint64_t limit = is_chacha ? UINT64_MAX : UINT64_MAX / 8;
    if (out) limit = is_chacha ? (uint64_t)UINT32_MAX * 64 : (UINT64_C(1) << 36) - 32;
    if ((!out && ctx->data_length) || (uint64_t)inl > limit - *length) return compat_error(BAD_CIPHER);
    uintptr_t work = (uintptr_t)ctx->work;
    if (is_chacha) {
        if (out && !ctx->data_length) bhash_compat_chacha_pad(work, ctx->aad_length);
        bhash_compat_chacha_update(work, (uintptr_t)out, (uintptr_t)in, inl, *length, !ctx->encrypt);
    } else {
        if (out && !ctx->data_length) bhash_compat_gcm_pad(work, ctx->aad_length);
        bhash_compat_gcm_update(work, (uintptr_t)out, (uintptr_t)in, inl, *length, !ctx->encrypt);
    }
    *length += inl;
    *outl = inl;
    return 1;
}

int EVP_CipherFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl) {
    if (!outl) return compat_error(BAD_CIPHER);
    *outl = 0;
    if (!start(ctx)) return 0;
    ctx->finished = 1;
    int ok;
    if (ctx->cipher->mode == EVP_CIPH_CBC_MODE) {
        ok = cbc_final(ctx, out, outl);
        compat_clear(ctx->pending, sizeof(ctx->pending));
        ctx->used = 0;
    } else {
        int64_t (*final)(uintptr_t, int64_t, int64_t, uintptr_t, int64_t) =
            ctx->cipher == &chacha ? bhash_compat_chacha_final : bhash_compat_gcm_final;
        ok = (ctx->encrypt || ctx->tag_length) &&
            final((uintptr_t)ctx->work, ctx->data_length, ctx->aad_length, (uintptr_t)ctx->tag, ctx->tag_length);
    }
    compat_clear(ctx->work, sizeof(ctx->work));
    compat_clear(ctx->iv, sizeof(ctx->iv));
    ctx->have_iv = 0;
    if (!ok) return compat_error(BAD_CIPHER);
    return 1;
}

int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl) {
    if (!ctx || !ctx->encrypt) return compat_error(BAD_CIPHER);
    return EVP_CipherUpdate(ctx, out, outl, in, inl);
}

int EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl) {
    if (!ctx || ctx->encrypt) return compat_error(BAD_CIPHER);
    return EVP_CipherUpdate(ctx, out, outl, in, inl);
}

int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl) {
    if (!ctx || !ctx->encrypt) return compat_error(BAD_CIPHER);
    return EVP_CipherFinal_ex(ctx, out, outl);
}

int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl) {
    if (!ctx || ctx->encrypt) return compat_error(BAD_CIPHER);
    return EVP_CipherFinal_ex(ctx, out, outl);
}
