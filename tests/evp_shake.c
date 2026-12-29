#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/obj_mac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "SHAKE EVP line %d: %s\n", __LINE__, #test); \
    exit(EXIT_FAILURE); \
} } while (0)

struct variant {
    const char *name, *alias;
    const EVP_MD *(*method)(void);
    int nid, rate;
};

static const struct variant variants[] = {
    {"SHAKE-128", "SHAKE128", EVP_shake128, NID_shake128, 168},
    {"SHAKE-256", "SHAKE256", EVP_shake256, NID_shake256, 136}
};

static unsigned char message[1000000];
static unsigned char output[1000001], reference[1000000];

static void compare(FILE *file, int write, size_t length) {
    if (write) CHECK(fwrite(output, 1, length, file) == length);
    else {
        CHECK(fread(reference, 1, length, file) == length);
        CHECK(!memcmp(output, reference, length));
    }
}

static void metadata(const struct variant *v, EVP_MD *md) {
    CHECK(md && EVP_MD_is_a(md, v->name) && EVP_MD_is_a(md, v->alias));
    CHECK(EVP_MD_get_type(md) == v->nid && EVP_MD_get_block_size(md) == v->rate);
    CHECK(EVP_MD_xof(md) && (EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF));
    CHECK(EVP_MD_get_size(md) == 0 && EVP_get_digestbyname(v->alias));
    CHECK(EVP_MD_gettable_ctx_params(md) && EVP_MD_settable_ctx_params(md));
    size_t block = 0, size = 1;
    int xof = 0;
    OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, &size),
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_BLOCK_SIZE, &block),
        OSSL_PARAM_int(OSSL_DIGEST_PARAM_XOF, &xof),
        OSSL_PARAM_END
    };
    CHECK(EVP_MD_get_params(md, params) == 1 && block == (size_t)v->rate && !size && xof == 1);
}

static void one_shot(FILE *file, int write, EVP_MD_CTX *ctx, const EVP_MD *md, size_t input, size_t length) {
    CHECK(EVP_DigestInit_ex(ctx, md, NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, input ? message : NULL, input) == 1);
    output[length] = 0xa5;
    CHECK(EVP_DigestFinalXOF(ctx, output, length) == 1 && output[length] == 0xa5);
    compare(file, write, length);
}

static void streaming(FILE *file, int write, const struct variant *v, EVP_MD_CTX *ctx, const EVP_MD *md) {
    size_t rate = (size_t)v->rate;
    size_t length = 4 * rate + 11;
    CHECK(EVP_DigestInit_ex(ctx, v->method(), NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, message, 1) == 1);
    CHECK(EVP_DigestUpdate(ctx, message + 1, rate - 1) == 1);
    CHECK(EVP_DigestUpdate(ctx, NULL, 0) == 1);
    CHECK(EVP_DigestUpdate(ctx, message + rate, 1) == 1);
    CHECK(EVP_DigestUpdate(ctx, message + rate + 1, 4097 - rate - 1) == 1);

    EVP_MD_CTX *copy = EVP_MD_CTX_dup(ctx);
    CHECK(copy && EVP_DigestFinalXOF(copy, reference, length) == 1);
    EVP_MD_CTX_free(copy);
    CHECK(EVP_DigestSqueeze(ctx, output, rate - 1) == 1);
    CHECK(EVP_DigestSqueeze(ctx, output + rate - 1, 1) == 1);
    CHECK(EVP_DigestSqueeze(ctx, output + rate, 1) == 1);
    copy = EVP_MD_CTX_dup(ctx);
    CHECK(copy);
    CHECK(EVP_DigestSqueeze(ctx, output + rate + 1, length - rate - 1) == 1);
    CHECK(!memcmp(output, reference, length));
    CHECK(EVP_DigestSqueeze(copy, reference, length - rate - 1) == 1);
    CHECK(!memcmp(output + rate + 1, reference, length - rate - 1));
    EVP_MD_CTX_free(copy);
    compare(file, write, length);

    CHECK(EVP_DigestInit_ex2(ctx, md, NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, message, 4097) == 1);
    for (size_t i = 0; i < length; ++i) CHECK(EVP_DigestSqueeze(ctx, output + i, 1) == 1);
    compare(file, write, length);
}

static void parameters(FILE *file, int write, EVP_MD_CTX *ctx, const EVP_MD *md) {
    size_t length = 513, reported = 0;
    OSSL_PARAM params[] = {OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_XOFLEN, &length), OSSL_PARAM_END};
    OSSL_PARAM get[] = {OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, &reported), OSSL_PARAM_END};
    CHECK(EVP_DigestInit_ex2(ctx, md, params) == 1);
    CHECK(EVP_MD_CTX_get_size(ctx) == (int)length);
    CHECK(EVP_MD_CTX_get_params(ctx, get) == 1 && reported == length);
    CHECK(EVP_DigestUpdate(ctx, message, 123) == 1);
    unsigned int count;
    CHECK(EVP_DigestFinal_ex(ctx, output, &count) == 1 && count == length);
    compare(file, write, count);

    CHECK(EVP_DigestInit_ex(ctx, md, NULL) == 1 && EVP_MD_CTX_get_size(ctx) == (int)length);
    length = 231;
    params[0] = OSSL_PARAM_construct_size_t(OSSL_DIGEST_PARAM_SIZE, &length);
    CHECK(EVP_MD_CTX_set_params(ctx, params) == 1);
    CHECK(EVP_DigestUpdate(ctx, message, 123) == 1);
    CHECK(EVP_DigestFinal(ctx, output, &count) == 1 && count == length);
    compare(file, write, count);

    CHECK(EVP_DigestInit_ex(ctx, md, NULL) == 1);
    CHECK(EVP_MD_CTX_ctrl(ctx, EVP_MD_CTRL_XOF_LEN, 79, NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, message, 123) == 1);
    CHECK(EVP_DigestFinal_ex(ctx, output, &count) == 1 && count == 79);
    compare(file, write, count);
}

static void errors(EVP_MD_CTX *ctx, const EVP_MD *md) {
    CHECK(EVP_MD_CTX_reset(ctx) == 1);
    CHECK(EVP_DigestInit_ex(ctx, md, NULL) == 1 && EVP_MD_CTX_get_size(ctx) == -1);
    CHECK(!EVP_DigestFinal_ex(ctx, output, NULL));
    ERR_clear_error();
    CHECK(EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1);
    CHECK(!EVP_DigestSqueeze(ctx, output, 32));
    ERR_clear_error();
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    CHECK(!EVP_DigestFinalXOF(ctx, output, 32));
    CHECK(EVP_DigestInit_ex(ctx, md, NULL) == 1);
    CHECK(!EVP_DigestFinalXOF(ctx, NULL, 1));
    CHECK(EVP_DigestSqueeze(ctx, output, 1) == 1);
    CHECK(!EVP_DigestUpdate(ctx, message, 1) && !EVP_DigestFinalXOF(ctx, output, 1));
    CHECK(EVP_DigestInit_ex(ctx, md, NULL) == 1);
    CHECK(EVP_DigestFinalXOF(ctx, output, 1) == 1);
    CHECK(!EVP_DigestSqueeze(ctx, output, 1) && !EVP_DigestFinalXOF(ctx, output, 1));
    CHECK(!EVP_Q_mac(NULL, "HMAC", NULL, EVP_MD_get0_name(md), NULL, message, 32, message, 16,
                     output, sizeof(output), NULL));
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)EVP_MD_get0_name(md), 0),
        OSSL_PARAM_END
    };
    CHECK(kctx && !EVP_KDF_CTX_set_params(kctx, params));
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    ERR_clear_error();
#endif
}

static void exercise(FILE *file, int write, const struct variant *v) {
    EVP_MD *md = EVP_MD_fetch(NULL, v->alias, NULL);
    metadata(v, md);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx);
    size_t rate = (size_t)v->rate;
    const size_t lengths[] = {0, 1, 16, 32, 64, rate - 1, rate, rate + 1, 2 * rate, 2 * rate + 1, 4097};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        one_shot(file, write, ctx, md, 0, lengths[i]);
        one_shot(file, write, ctx, md, lengths[i], 2 * rate + 1);
    }
    one_shot(file, write, ctx, md, sizeof(message), sizeof(reference));
    streaming(file, write, v, ctx, md);
    parameters(file, write, ctx, md);
    errors(ctx, md);
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    printf("EVP %s %s passed\n", v->name, write ? "generate" : "verify");
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    int write = !strcmp(argv[1], "generate");
    CHECK(write || !strcmp(argv[1], "verify"));
    FILE *file = NULL;
#ifdef _WIN32
    CHECK(fopen_s(&file, argv[2], write ? "wb" : "rb") == 0);
#else
    file = fopen(argv[2], write ? "wb" : "rb");
#endif
    CHECK(file);
    for (size_t i = 0; i < sizeof(message); ++i) message[i] = (unsigned char)(i * 37 + 11);
    for (size_t i = 0; i < sizeof(variants) / sizeof(variants[0]); ++i) exercise(file, write, &variants[i]);
    if (!write) CHECK(fgetc(file) == EOF && !ferror(file));
    CHECK(fclose(file) == 0);
    printf("EVP SHAKE %s %s passed\n", argv[1], argv[2]);
    return 0;
}
