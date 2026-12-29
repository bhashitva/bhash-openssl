#include <openssl/kdf.h>
#include <openssl/params.h>
#include <stdint.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "EVP_KDF failure at line %d: %s\n", __LINE__, #test); \
    exit(1); \
} } while (0)

static EVP_KDF_CTX *context(const char *name) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, name, NULL);
    CHECK(kdf && EVP_KDF_is_a(kdf, name) && EVP_KDF_get0_name(kdf));
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    CHECK(ctx && EVP_KDF_CTX_kdf(ctx) == kdf);
    EVP_KDF_free(kdf);
    return ctx;
}

static void vector_hkdf(EVP_KDF_CTX *ctx) {
    // RFC 5869, test case 1.
    unsigned char key[22], salt[13], info[10], output[42], prk[32];
    const unsigned char expected[] =
        "\x3c\xb2\x5f\x25\xfa\xac\xd5\x7a\x90\x43\x4f\x64\xd0\x36\x2f\x2a"
        "\x2d\x2d\x0a\x90\xcf\x1a\x5a\x4c\x5d\xb0\x2d\x56\xec\xc4\xc5\xbf"
        "\x34\x00\x72\x08\xd5\xb8\x87\x18\x58\x65";
    memset(key, 0x0b, sizeof(key));
    for (int i = 0; i < 13; ++i) salt[i] = (unsigned char)i;
    for (int i = 0; i < 10; ++i) info[i] = (unsigned char)(0xf0+i);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, key, sizeof(key)),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, sizeof(salt)),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, 3),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info + 3, 7),
        OSSL_PARAM_construct_end()
    };
    CHECK(EVP_KDF_derive(ctx, output, sizeof(output), params));
    CHECK(!memcmp(output, expected, sizeof(output)));
    int mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
    OSSL_PARAM set[] = {OSSL_PARAM_int(OSSL_KDF_PARAM_MODE, &mode), OSSL_PARAM_END};
    CHECK(EVP_KDF_CTX_set_params(ctx, set) && EVP_KDF_CTX_get_kdf_size(ctx) == sizeof(prk));
    CHECK(!EVP_KDF_derive(ctx, output, sizeof(output), NULL));
    ERR_clear_error();
    CHECK(EVP_KDF_derive(ctx, prk, sizeof(prk), NULL));
    OSSL_PARAM expand[] = {
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_MODE, "EXPAND_ONLY", 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, prk, sizeof(prk)),
        OSSL_PARAM_END
    };
    CHECK(EVP_KDF_derive(ctx, output, sizeof(output), expand));
    CHECK(!memcmp(output, expected, sizeof(output)));
    EVP_KDF_CTX_reset(ctx);
    CHECK(!EVP_KDF_derive(ctx, output, sizeof(output), NULL));
    ERR_clear_error();
}

static void hkdf_cases(FILE *file) {
    EVP_KDF_CTX *ctx = context("hkdf");
    vector_hkdf(ctx);
    unsigned char key[159], salt[135], info[1220], output[255 * 64], other[255 * 64];
    for (size_t i = 0; i < sizeof(key); ++i) key[i] = (unsigned char)(i * 5);
    for (size_t i = 0; i < sizeof(salt); ++i) salt[i] = (unsigned char)(i * 7);
    for (size_t i = 0; i < sizeof(info); ++i) info[i] = (unsigned char)(i * 9);
    char names[][10] = {"SHA1","SHA-256","SHA384","SHA2-512"};
    const size_t sizes[] = {20, 32, 48, 64};
    for (size_t i = 0; i < 4; ++i) {
        size_t size = sizes[i];
        OSSL_PARAM params[] = {
            OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, names[i], 0),
            OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, key, sizeof(key)),
            OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, salt, sizeof(salt)),
            OSSL_PARAM_octet_string(OSSL_KDF_PARAM_INFO, info, sizeof(info)),
            OSSL_PARAM_END
        };
        CHECK(EVP_KDF_CTX_set_params(ctx, params));
        CHECK(EVP_KDF_CTX_get_kdf_size(ctx) == SIZE_MAX);
        EVP_KDF_CTX *copy = EVP_KDF_CTX_dup(ctx);
        CHECK(copy);
        EVP_KDF_CTX_reset(ctx);
        size_t length = size * 2 + 1;
        CHECK(EVP_KDF_derive(copy, output, length, NULL));
        CHECK(fwrite(output, 1, length, file) == length);
        size_t reported = 0;
        OSSL_PARAM query[] = {OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, &reported), OSSL_PARAM_END};
        CHECK(EVP_KDF_CTX_get_params(copy, query) && reported == SIZE_MAX);
        CHECK(EVP_KDF_derive(copy, other, 255 * size, NULL));
        CHECK(!memcmp(output, other, length));
        CHECK(fwrite(other, 1, 255 * size, file) == 255 * size);
        CHECK(!EVP_KDF_derive(copy, other, 255 * size + 1, NULL));
        ERR_clear_error();
        EVP_KDF_CTX_free(copy);
        // Omit salt and info, and use an explicitly empty input key.
        params[1].data_size = 0;
        params[2] = OSSL_PARAM_construct_end();
        CHECK(EVP_KDF_derive(ctx, output, size, params));
        CHECK(fwrite(output, 1, size, file) == size);
        EVP_KDF_CTX_reset(ctx);
    }
    EVP_KDF_CTX_free(ctx);
}

static void vector_pbkdf2(EVP_KDF_CTX *ctx) {
    // RFC 6070, first test case. The default digest is SHA-1.
    const unsigned char expected[] = "\x0c\x60\xc8\x0f\x96\x1f\x0e\x71\xf3\xa9\xb5\x24\xaf\x60\x12\x06\x2f\xe0\x37\xa6";
    unsigned char output[20];
    unsigned int iterations = 1;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PASSWORD, "password", 8),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, "salt", 4),
        OSSL_PARAM_uint(OSSL_KDF_PARAM_ITER, &iterations),
        OSSL_PARAM_END
    };
    CHECK(EVP_KDF_derive(ctx, output, sizeof(output), params));
    CHECK(!memcmp(output, expected, sizeof(output)));
    iterations = 0;
    CHECK(!EVP_KDF_CTX_set_params(ctx, params));
    ERR_clear_error();
    EVP_KDF_CTX_reset(ctx);
    CHECK(!EVP_KDF_derive(ctx, output, sizeof(output), NULL));
    ERR_clear_error();
}

static void pbkdf2_cases(FILE *file) {
    EVP_KDF_CTX *ctx = context("PBKDF2");
    vector_pbkdf2(ctx);
    unsigned char password[145], salt[129], output[130], other[130];
    for (size_t i = 0; i < sizeof(password); ++i) password[i] = (unsigned char)(i * 11);
    for (size_t i = 0; i < sizeof(salt); ++i) salt[i] = (unsigned char)(i * 13);
    char names[][10] = {"SHA1","SHA256","SHA-384","SHA512"};
    int strict = 0;
    uint64_t rounds = 3;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PASSWORD, password, sizeof(password)),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, salt, sizeof(salt)),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, names[0], 0),
        OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER, &rounds),
        OSSL_PARAM_END
    };
    CHECK(EVP_KDF_CTX_get_kdf_size(ctx) == SIZE_MAX);
    for (size_t i = 0; i < 4; ++i) {
        params[2].data = names[i];
        params[2].data_size = strlen(names[i]);
        CHECK(EVP_KDF_derive(ctx, output, sizeof(output), params));
        CHECK(fwrite(output, 1, sizeof(output), file) == sizeof(output));
        EVP_KDF_CTX *copy = EVP_KDF_CTX_dup(ctx);
        CHECK(copy);
        EVP_KDF_CTX_reset(ctx);
        CHECK(EVP_KDF_derive(copy, other, sizeof(other), NULL) && !memcmp(output, other, sizeof(output)));
        EVP_KDF_CTX_free(copy);
    }
    // Check the default iteration count and the optional lower-bound policy.
    params[2] = OSSL_PARAM_construct_end();
    CHECK(EVP_KDF_derive(ctx, output, 32, params));
    CHECK(fwrite(output, 1, 32, file) == 32);
    OSSL_PARAM policy[] = {OSSL_PARAM_int(OSSL_KDF_PARAM_PKCS5, &strict), OSSL_PARAM_END};
    CHECK(!EVP_KDF_derive(ctx, other, 13, policy));
    ERR_clear_error();
    CHECK(EVP_KDF_derive(ctx, other, 32, policy) && !memcmp(output, other, 32));
    EVP_KDF_CTX_free(ctx);
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
#ifdef _WIN32
    FILE *file = NULL;
    CHECK(!fopen_s(&file, argv[1], "wb"));
#else
    FILE *file = fopen(argv[1], "wb");
#endif
    CHECK(file);
    hkdf_cases(file);
    pbkdf2_cases(file);
    CHECK(!fclose(file));
    printf("EVP_KDF HKDF and PBKDF2 %s passed\n", argv[1]);
    return 0;
}
