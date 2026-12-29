#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "EVP_MAC failure at line %d: %s\n", __LINE__, #test); \
    exit(1); \
} } while (0)

static void known_answer(void) {
    // RFC 4231, test case 1.
    const unsigned char expected[] =
        "\xb0\x34\x4c\x61\xd8\xdb\x38\x53\x5c\xa8\xaf\xce\xaf\x0b\xf1\x2b"
        "\x88\x1d\xc2\x00\xc9\x83\x3d\xa7\x26\xe9\x37\x6c\x2e\x32\xcf\xf7";
    unsigned char key[20], out[EVP_MAX_MD_SIZE];
    memset(key, 0x0b, sizeof(key));
    size_t length;
    CHECK(EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, key, sizeof(key),
                    (const unsigned char *)"Hi There", 8, out, sizeof(out), &length) == out);
    CHECK(length == 32 && !memcmp(out, expected, length));
#if !defined(_WIN32) || !defined(BHASH_REFERENCE)
    // The Windows reference executable uses Bhash headers with the OpenSSL DLL.
    unsigned char *allocated = EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, key, sizeof(key),
                                        (const unsigned char *)"Hi There", 8, NULL, 0, &length);
    CHECK(allocated && length == 32 && !memcmp(allocated, expected, length));
    OPENSSL_free(allocated);
#endif
}

static void check_sizes(EVP_MAC_CTX *ctx, size_t expected, size_t block) {
    size_t size = 0, block_size = 0;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &size),
        OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_BLOCK_SIZE, &block_size),
        OSSL_PARAM_construct_end()
    };
    CHECK(EVP_MAC_CTX_get_mac_size(ctx) == expected && EVP_MAC_CTX_get_block_size(ctx) == block);
    CHECK(EVP_MAC_CTX_get_params(ctx, params) && size == expected && block_size == block);
}

static void exercise(FILE *file, EVP_MAC_CTX *ctx, char *digest, size_t size, size_t block,
                     unsigned char *key, size_t keylen, const unsigned char *data, size_t length) {
    unsigned char out[EVP_MAX_MD_SIZE], expected[EVP_MAX_MD_SIZE];
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, key, keylen),
        OSSL_PARAM_construct_end()
    };
    CHECK(EVP_MAC_CTX_set_params(ctx, params));
    CHECK(EVP_MAC_init(ctx, NULL, 0, NULL));
    check_sizes(ctx, size, block);
    CHECK(EVP_MAC_update(ctx, NULL, 0));
    size_t split = length < 131 ? length : 131;
    CHECK(EVP_MAC_update(ctx, data, split));
    EVP_MAC_CTX *copy = EVP_MAC_CTX_dup(ctx);
    CHECK(copy);
    CHECK(EVP_MAC_update(copy, data + split, length - split));
    size_t n;
    CHECK(EVP_MAC_final(copy, expected, &n, sizeof(expected)) && n == size);
    EVP_MAC_CTX_free(copy);
    for (size_t offset = split; offset < length;) {
        size_t chunk = length - offset;
        if (chunk > 17) chunk = 17;
        CHECK(EVP_MAC_update(ctx, data + offset, chunk));
        offset += chunk;
    }
    CHECK(EVP_MAC_final(ctx, NULL, &n, 0) && n == size);
    memset(out, 0xa5, sizeof(out));
    CHECK(!EVP_MAC_final(ctx, out, &n, size - 1) && out[0] == 0xa5);
    ERR_clear_error();
    CHECK(EVP_MAC_final(ctx, out, &n, sizeof(out)) && n == size && !memcmp(out, expected, size));
    CHECK(fwrite(out, 1, size, file) == size);
    CHECK(EVP_MAC_init(ctx, NULL, 0, NULL) && EVP_MAC_update(ctx, data, length));
    CHECK(EVP_MAC_final(ctx, out, &n, sizeof(out)) && n == size && !memcmp(out, expected, size));
    CHECK(EVP_Q_mac(NULL, "hmac", NULL, digest, NULL, key, keylen, data, length, out, sizeof(out), &n) == out);
    CHECK(n == size && !memcmp(out, expected, size));
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    known_answer();
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "hmac", NULL);
    CHECK(mac && EVP_MAC_is_a(mac, "HMAC") && !EVP_MAC_is_a(mac, "CMAC"));
    CHECK(!strcmp(EVP_MAC_get0_name(mac), "HMAC"));
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    CHECK(ctx && EVP_MAC_CTX_get0_mac(ctx) == mac);
    EVP_MAC_free(mac);
    CHECK(!EVP_MAC_init(ctx, NULL, 0, NULL));
    ERR_clear_error();
    OSSL_PARAM invalid[] = {OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_DIGEST, "invalid-digest", 0), OSSL_PARAM_END};
    CHECK(!EVP_MAC_CTX_set_params(ctx, invalid));
    ERR_clear_error();
    CHECK(!EVP_MAC_CTX_set_params(ctx, (OSSL_PARAM[]){OSSL_PARAM_int(OSSL_MAC_PARAM_DIGEST, NULL), OSSL_PARAM_END}));
    ERR_clear_error();
#ifdef _WIN32
    FILE *file = NULL;
    CHECK(!fopen_s(&file, argv[1], "wb"));
#else
    FILE *file = fopen(argv[1], "wb");
#endif
    CHECK(file);
    unsigned char key[257], data[4097];
    for (size_t i = 0; i < sizeof(key); ++i) key[i] = (unsigned char)(i * 17 + 1);
    for (size_t i = 0; i < sizeof(data); ++i) data[i] = (unsigned char)(i * 7 + 3);
    const size_t keys[] = {0, 1, 63, 64, 65, 127, 128, 129, 257};
    const size_t lengths[] = {0, 1, 55, 56, 63, 64, 111, 112, 127, 128, 129, 4097};
    char names[][12] = {"SHA256", "SHA2-384", "sha-512"};
    for (size_t i = 0; i < 3; ++i) {
        size_t size = 32 + i * 16;
        size_t block = i ? 128 : 64;
        for (size_t j = 0; j < sizeof(keys)/sizeof(*keys); ++j)
            for (size_t k = 0; k < sizeof(lengths)/sizeof(*lengths); ++k)
                exercise(file, ctx, names[i], size, block, key, keys[j], data, lengths[k]);
    }
    EVP_MAC_CTX_free(ctx);
    CHECK(!fclose(file));
    printf("EVP_MAC HMAC %s passed for SHA-256, SHA-384 and SHA-512\n", argv[1]);
    return 0;
}
