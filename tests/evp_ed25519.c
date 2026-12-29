#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "Ed25519 EVP line %d: %s\n", __LINE__, #test); \
    unsigned long error; \
    while ((error = ERR_get_error()) != 0) fprintf(stderr, "Ed25519 EVP %s\n", ERR_error_string(error, NULL)); \
    exit(EXIT_FAILURE); \
} } while (0)

static size_t exchange(const char *peer, const char *name, unsigned char *data, size_t size, int write) {
    char path[128];
    int n = snprintf(path, sizeof(path), "%s-ed25519-%s.bin", peer, name);
    CHECK(n > 0 && (size_t)n < sizeof(path));
    FILE *file = NULL;
#ifdef _WIN32
    CHECK(fopen_s(&file, path, write ? "wb" : "rb") == 0);
#else
    file = fopen(path, write ? "wb" : "rb");
#endif
    CHECK(file);
    size_t length = write ? fwrite(data, 1, size, file) : fread(data, 1, size, file);
    CHECK(length && !ferror(file) && (write ? length == size : feof(file)));
    CHECK(fclose(file) == 0);
    return length;
}

static void check_key(EVP_PKEY *key, int private_key) {
    CHECK(key && EVP_PKEY_is_a(key, "ED25519") && EVP_PKEY_get_size(key) == 64);
    size_t length = 0;
    CHECK(EVP_PKEY_get_raw_public_key(key, NULL, &length) == 1 && length == 32);
    if (private_key) CHECK(EVP_PKEY_get_raw_private_key(key, NULL, &length) == 1 && length == 32);
    else {
        CHECK(EVP_PKEY_get_raw_private_key(key, NULL, &length) <= 0);
        ERR_clear_error();
    }
}

static void export_key(const char *peer, EVP_PKEY *key) {
    unsigned char data[64];
    size_t length = sizeof(data);
    CHECK(EVP_PKEY_get_raw_private_key(key, data, &length) == 1 && length == 32);
    exchange(peer, "seed", data, length, 1);
    length = sizeof(data);
    CHECK(EVP_PKEY_get_raw_public_key(key, data, &length) == 1 && length == 32);
    exchange(peer, "point", data, length, 1);
    unsigned char *cursor = data;
    CHECK(i2d_PrivateKey(key, NULL) == 48 && i2d_PrivateKey(key, &cursor) == 48 && cursor == data + 48);
    exchange(peer, "pkcs8", data, 48, 1);
    cursor = data;
    CHECK(i2d_PUBKEY(key, NULL) == 44 && i2d_PUBKEY(key, &cursor) == 44 && cursor == data + 44);
    exchange(peer, "spki", data, 44, 1);
}

static void check_imports(const char *peer, EVP_PKEY **private_key, EVP_PKEY **public_key) {
    unsigned char data[65], seed[33], point[33], actual[32];
    CHECK(exchange(peer, "seed", seed, sizeof(seed), 0) == 32);
    CHECK(exchange(peer, "point", point, sizeof(point), 0) == 32);
    CHECK(exchange(peer, "pkcs8", data, sizeof(data), 0) == 48);
    const unsigned char *cursor = data;
    *private_key = d2i_AutoPrivateKey(NULL, &cursor, 48);
    CHECK(cursor == data + 48);
    check_key(*private_key, 1);
    CHECK(exchange(peer, "spki", data, sizeof(data), 0) == 44);
    cursor = data;
    *public_key = d2i_PUBKEY(NULL, &cursor, 44);
    CHECK(cursor == data + 44);
    check_key(*public_key, 0);
    size_t length = sizeof(actual);
    CHECK(EVP_PKEY_get_raw_private_key(*private_key, actual, &length) == 1 && !memcmp(actual, seed, 32));
    CHECK(EVP_PKEY_get_raw_public_key(*public_key, actual, &length) == 1 && !memcmp(actual, point, 32));
    EVP_PKEY *raw = EVP_PKEY_new_raw_private_key_ex(NULL, "ED25519", NULL, seed, 32);
    check_key(raw, 1);
    CHECK(EVP_PKEY_get_raw_public_key(raw, actual, &length) == 1 && !memcmp(actual, point, 32));
    EVP_PKEY_free(raw);
    raw = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, point, 32);
    check_key(raw, 0);
    EVP_PKEY_free(raw);
    CHECK(!EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 31));
    CHECK(!EVP_PKEY_new_raw_public_key_ex(NULL, "ED25519", NULL, point, 33));
    ERR_clear_error();

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, seed, 32),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, 32),
        OSSL_PARAM_END
    };
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ED25519", NULL);
    CHECK(ctx && EVP_PKEY_fromdata_init(ctx) == 1);
    raw = NULL;
    CHECK(EVP_PKEY_fromdata(ctx, &raw, EVP_PKEY_KEYPAIR, params) == 1);
    check_key(raw, 1);
    CHECK(EVP_PKEY_get_raw_public_key(raw, actual, &length) == 1 && !memcmp(actual, point, 32));
    EVP_PKEY_free(raw);
    EVP_PKEY_CTX_free(ctx);
}

static void sign_message(EVP_PKEY *key, const unsigned char *message, size_t length, unsigned char *signature) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1);
    size_t size = 0;
    CHECK(EVP_DigestSign(ctx, NULL, &size, message, length) == 1 && size == 64);
    CHECK(EVP_DigestSign(ctx, signature, &size, message, length) == 1 && size == 64);
    EVP_MD_CTX_free(ctx);
}

static int verify_message(EVP_PKEY *key, const unsigned char *message, size_t length,
                          const unsigned char *signature, size_t size) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL) == 1);
    int ok = EVP_DigestVerify(ctx, signature, size, message, length);
    EVP_MD_CTX_free(ctx);
    return ok;
}

static void check_message_api(EVP_PKEY *private_key, EVP_PKEY *public_key) {
    EVP_SIGNATURE *algorithm = EVP_SIGNATURE_fetch(NULL, "ED25519", NULL);
    EVP_PKEY_CTX *sign = EVP_PKEY_CTX_new_from_pkey(NULL, private_key, NULL);
    EVP_PKEY_CTX *verify = EVP_PKEY_CTX_new_from_pkey(NULL, public_key, NULL);
    CHECK(algorithm && sign && verify);
    CHECK(EVP_PKEY_sign_message_init(sign, algorithm, NULL) == 1);
    CHECK(EVP_PKEY_verify_message_init(verify, algorithm, NULL) == 1);
    const unsigned char message[] = "pure Ed25519";
    unsigned char sig[64], expected[64];
    size_t size = sizeof(sig);
    CHECK(EVP_PKEY_sign(sign, sig, &size, message, sizeof(message)) == 1 && size == 64);
    sign_message(private_key, message, sizeof(message), expected);
    CHECK(!memcmp(sig, expected, size));
    CHECK(EVP_PKEY_verify(verify, sig, size, message, sizeof(message)) == 1);
    EVP_PKEY_CTX_free(sign);
    EVP_PKEY_CTX_free(verify);
    EVP_SIGNATURE_free(algorithm);
}

static void check_errors(EVP_PKEY *private_key, EVP_PKEY *public_key) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char sig[64];
    size_t size = sizeof(sig);
    CHECK(ctx && EVP_DigestSignInit(ctx, NULL, EVP_sha512(), NULL, private_key) <= 0);
    ERR_clear_error();
    CHECK(EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, private_key, NULL) == 1);
    CHECK(EVP_DigestSignUpdate(ctx, "x", 1) <= 0);
    ERR_clear_error();
    CHECK(EVP_DigestSignInit(ctx, NULL, NULL, NULL, public_key) <= 0 ||
          EVP_DigestSign(ctx, sig, &size, (const unsigned char *)"x", 1) <= 0);
    ERR_clear_error();
    CHECK(EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, public_key) == 1);
    CHECK(EVP_DigestVerifyUpdate(ctx, "x", 1) <= 0);
    ERR_clear_error();
    EVP_MD_CTX_free(ctx);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    unsigned char identity[32] = {1};
    CHECK(!EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, identity, sizeof(identity)));
    ERR_clear_error();
    ctx = EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, private_key) == 1);
    size = 63;
    CHECK(EVP_DigestSign(ctx, sig, &size, NULL, 0) <= 0);
    EVP_MD_CTX_free(ctx);
    ERR_clear_error();
#endif
}

static void check_messages(const char *peer, EVP_PKEY *private_key, EVP_PKEY *public_key) {
    static const size_t sizes[] = {0, 1, 47, 48, 64, 80, 96, 128, 1025, 131071};
    static unsigned char data[131071];
    for (size_t i = 0; i < sizeof(data); ++i) data[i] = (unsigned char)(i * 37 + 11);
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        size_t length = sizes[i];
        const unsigned char *message = length ? data : NULL;
        unsigned char sig[65], expected[64];
        char name[32];
        CHECK(snprintf(name, sizeof(name), "sig-%zu", length) > 0);
        sign_message(private_key, message, length, expected);
        if (!public_key) {
            exchange(peer, name, expected, sizeof(expected), 1);
            continue;
        }
        CHECK(exchange(peer, name, sig, sizeof(sig), 0) == 64);
        CHECK(!memcmp(sig, expected, 64));
        CHECK(verify_message(public_key, message, length, sig, 64) == 1);
        CHECK(verify_message(public_key, message, length, sig, 63) <= 0);
        CHECK(verify_message(public_key, data, length ? length - 1 : 1, sig, 64) <= 0);
        sig[0] ^= 1;
        CHECK(verify_message(public_key, message, length, sig, 64) <= 0);
        ERR_clear_error();
    }
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    const char *peer = argv[2];
    EVP_PKEY *private_key = NULL, *public_key = NULL;
    if (!strcmp(argv[1], "generate")) {
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ED25519", NULL);
        CHECK(ctx && EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_generate(ctx, &private_key) == 1);
        EVP_PKEY_CTX_free(ctx);
        check_key(private_key, 1);
        export_key(peer, private_key);
        EVP_PKEY *quick = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
        check_key(quick, 1);
        EVP_PKEY_free(quick);
    } else {
        CHECK(!strcmp(argv[1], "verify"));
        check_imports(peer, &private_key, &public_key);
        check_errors(private_key, public_key);
        check_message_api(private_key, public_key);
    }
    check_messages(peer, private_key, public_key);
    EVP_PKEY_free(private_key);
    EVP_PKEY_free(public_key);
    printf("EVP Ed25519 %s %s passed\n", argv[1], peer);
    return 0;
}
