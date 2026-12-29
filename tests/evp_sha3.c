#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/obj_mac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "SHA3 EVP line %d: %s\n", __LINE__, #test); \
    exit(EXIT_FAILURE); \
} } while (0)

struct variant {
    const char *name;
    const EVP_MD *(*method)(void);
    int nid, length, rate;
};

static const struct variant variants[] = {
    {"SHA3-224", EVP_sha3_224, NID_sha3_224, 28, 144},
    {"SHA3-256", EVP_sha3_256, NID_sha3_256, 32, 136},
    {"SHA3-384", EVP_sha3_384, NID_sha3_384, 48, 104},
    {"SHA3-512", EVP_sha3_512, NID_sha3_512, 64, 72}
};

static unsigned char message[1000000];

static void compare(FILE *file, int write, const unsigned char *data, size_t length) {
    unsigned char reference[EVP_MAX_MD_SIZE];
    CHECK(length <= sizeof(reference));
    if (write) CHECK(fwrite(data, 1, length, file) == length);
    else {
        CHECK(fread(reference, 1, length, file) == length);
        CHECK(!memcmp(data, reference, length));
    }
}

static void digest_case(FILE *file, int write, const struct variant *v, const EVP_MD *md, size_t length) {
    unsigned char expected[EVP_MAX_MD_SIZE], output[EVP_MAX_MD_SIZE + 1];
    size_t size;
    CHECK(EVP_Q_digest(NULL, v->name, NULL, message, length, expected, &size) == 1);
    CHECK(size == (size_t)v->length);
    compare(file, write, expected, size);
    unsigned int count;
    memset(output, 0xa5, sizeof(output));
    CHECK(EVP_Digest(message, length, output, &count, v->method(), NULL) == 1);
    CHECK(count == size && !memcmp(output, expected, size) && output[size] == 0xa5);

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestInit_ex2(ctx, md, NULL) == 1);
    CHECK(EVP_MD_CTX_get_size(ctx) == v->length && EVP_MD_CTX_get_block_size(ctx) == v->rate);
    CHECK(EVP_DigestUpdate(ctx, NULL, 0) == 1);
    size_t prefix = length < (size_t)v->rate - 1 ? length : (size_t)v->rate - 1;
    CHECK(EVP_DigestUpdate(ctx, message, prefix) == 1);
    EVP_MD_CTX *copy = EVP_MD_CTX_dup(ctx);
    CHECK(copy && EVP_DigestUpdate(copy, message + prefix, length - prefix) == 1);
    CHECK(EVP_DigestFinal_ex(copy, output, &count) == 1 && count == size && !memcmp(output, expected, size));
    EVP_MD_CTX_free(copy);

    // The original remains independent of the snapshot, including its partial block.
    for (size_t i = prefix; i < length;) {
        size_t step = 1 + i % 31;
        if (step > length - i) step = length - i;
        CHECK(EVP_DigestUpdate(ctx, message + i, step) == 1);
        i += step;
    }
    CHECK(EVP_DigestFinal_ex(ctx, output, &count) == 1 && count == size && !memcmp(output, expected, size));
    CHECK(EVP_DigestInit_ex(ctx, NULL, NULL) == 1);
    CHECK(EVP_DigestUpdate(ctx, message, length) == 1);
    CHECK(EVP_DigestFinal(ctx, output, &count) == 1 && count == size && !memcmp(output, expected, size));
    EVP_MD_CTX_free(ctx);
}

static void keyed_cases(FILE *file, int write, const struct variant *v) {
    unsigned char output[EVP_MAX_MD_SIZE];
    size_t length;
    for (int delta = -1; delta <= 1; ++delta) {
        CHECK(EVP_Q_mac(NULL, "HMAC", NULL, v->name, NULL, message, (size_t)(v->rate + delta),
                        message + 200, 307, output, sizeof(output), &length) == output);
        CHECK(length == (size_t)v->length);
        compare(file, write, output, length);
    }
    const char *algorithms[] = {"HKDF", "PBKDF2"};
    for (size_t i = 0; i < 2; ++i) {
        EVP_KDF *kdf = EVP_KDF_fetch(NULL, algorithms[i], NULL);
        CHECK(kdf);
        EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
        EVP_KDF_free(kdf);
        unsigned int rounds = 17;
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)v->name, 0),
            OSSL_PARAM_construct_octet_string(i ? OSSL_KDF_PARAM_PASSWORD : OSSL_KDF_PARAM_KEY, message, 149),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, message + 200, 16),
            i ? OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &rounds) : OSSL_PARAM_construct_end(),
            OSSL_PARAM_END
        };
        CHECK(ctx && EVP_KDF_derive(ctx, output, sizeof(output), params) == 1);
        compare(file, write, output, sizeof(output));
        EVP_KDF_CTX_free(ctx);
    }
}

static void exercise(FILE *file, int write, const struct variant *v) {
    EVP_MD *md = EVP_MD_fetch(NULL, v->name, NULL);
    CHECK(md && EVP_MD_is_a(md, v->name) && !strcmp(EVP_MD_get0_name(md), v->name));
    CHECK(EVP_MD_get_type(md) == v->nid && EVP_MD_get_size(md) == v->length);
    CHECK(EVP_MD_get_block_size(md) == v->rate && EVP_get_digestbyname(v->name));
    CHECK(EVP_MD_up_ref(md) == 1);
    EVP_MD_free(md);
    size_t rate = (size_t)v->rate;
    const size_t lengths[] = {0, 1, 3, rate - 2, rate - 1, rate, rate + 1,
                              2 * rate - 1, 2 * rate, 2 * rate + 1, 4097, sizeof(message)};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i)
        digest_case(file, write, v, md, lengths[i]);
    EVP_MD_free(md);
    keyed_cases(file, write, v);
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
    CHECK(!EVP_MD_fetch(NULL, "SHA3-999", NULL));
    ERR_clear_error();
    CHECK(!EVP_MD_fetch(NULL, "SHA3-256", "provider=missing"));
    ERR_clear_error();
    CHECK(EVP_get_digestbyname("sha3-224"));
    printf("EVP SHA3 %s %s passed\n", argv[1], argv[2]);
    return 0;
}
